(function () {
  "use strict";

  // Replaces the children of `target` with the nodes of an HTML fragment fetched
  // from our own origin. The markup is parsed by DOMParser into an inert document
  // and nodes are moved over, so no string is ever interpreted as live HTML.
  async function fetchFragment(url) {
    const resp = await fetch(url, { credentials: "same-origin", headers: { Accept: "text/html" } });
    if (!resp.ok) {
      throw new Error("fragment request failed: " + resp.status);
    }
    const text = await resp.text();
    return new DOMParser().parseFromString(text, "text/html");
  }

  // ---- Technician console: live search, filters and quick views ----
  function initConsoleSearch() {
    const form = document.getElementById("ticket-filters");
    const tbody = document.getElementById("ticket-rows");
    if (!form || !tbody) {
      return;
    }
    const rowsUrl = form.getAttribute("data-rows-url") || "/tickets/rows";
    const viewInput = document.getElementById("view-input");
    const pills = Array.from(document.querySelectorAll(".pill-tabs .pill"));
    let timer = null;
    let sequence = 0;

    function currentQuery() {
      const params = new URLSearchParams();
      new FormData(form).forEach(function (value, key) {
        if (typeof value === "string" && value !== "") {
          params.set(key, value);
        }
      });
      return params;
    }

    async function refresh() {
      const mine = ++sequence;
      const params = currentQuery();
      try {
        const doc = await fetchFragment(rowsUrl + "?" + params.toString());
        if (mine !== sequence) {
          return; // a newer request superseded this one
        }
        tbody.replaceChildren(...Array.from(doc.querySelectorAll("tbody > tr")));
        window.history.replaceState(null, "", "/tickets?" + params.toString());
      } catch (_err) {
        // Keep the current rows; the form still submits normally without JS.
      }
    }

    function schedule() {
      window.clearTimeout(timer);
      timer = window.setTimeout(refresh, 250);
    }

    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      refresh();
    });
    form.addEventListener("input", schedule);
    form.addEventListener("change", schedule);

    pills.forEach(function (pill) {
      pill.addEventListener("click", function (ev) {
        ev.preventDefault();
        if (viewInput) {
          viewInput.value = pill.getAttribute("data-view") || "all";
        }
        pills.forEach(function (p) {
          p.classList.toggle("pill-active", p === pill);
        });
        refresh();
      });
    });
  }

  // ---- Live updates over /ws ----
  const root = document.querySelector("[data-ws-room]");

  function initLive() {
    if (!root) {
      return;
    }
    const room = root.getAttribute("data-ws-room");
    const presenceEl = document.getElementById("live-presence");
    const feedEl = document.getElementById("live-events");
    const cardsEl = document.getElementById("portal-cards");

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = proto + "//" + window.location.host + "/ws?room=" + encodeURIComponent(room);

    function appendStatusLine(text) {
      if (!feedEl) {
        return;
      }
      const item = document.createElement("li");
      item.textContent = text;
      feedEl.prepend(item);
    }

    // The portal never displays event payloads (they may concern other people's
    // tickets); an event only triggers a refresh of the caller's own cards.
    let cardsTimer = null;
    function refreshCards() {
      if (!cardsEl) {
        return;
      }
      window.clearTimeout(cardsTimer);
      cardsTimer = window.setTimeout(async function () {
        try {
          const doc = await fetchFragment(cardsEl.getAttribute("data-fragment-url") || "/portal/cards");
          const fresh = doc.body.firstElementChild;
          if (fresh) {
            cardsEl.replaceChildren(...Array.from(fresh.childNodes));
          }
        } catch (_err) {
          // Ignore; the next event or a reload will catch up.
        }
      }, 300);
    }

    function connect() {
      const ws = new WebSocket(wsUrl);
      ws.addEventListener("open", function () {
        if (presenceEl) {
          presenceEl.textContent = "Live updates connected";
        }
      });
      ws.addEventListener("message", function (ev) {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "presence_changed" && presenceEl) {
            const users = Array.isArray(msg.active_users) ? msg.active_users.join(", ") : "";
            presenceEl.textContent = "Active viewers: " + (users || "none");
          } else if (msg.type === "ticket_followup_added") {
            const tag = msg.is_private ? "[Private] " : "";
            appendStatusLine(tag + "New followup by " + msg.author_name);
            refreshCards();
          } else if (msg.type === "ticket_updated") {
            appendStatusLine("Ticket status updated to " + msg.status);
            refreshCards();
          } else if (msg.type === "ticket_created") {
            appendStatusLine("New ticket created: " + msg.title + " (" + msg.priority + ")");
            refreshCards();
          }
        } catch (_err) {
          // Ignore malformed frames
        }
      });
      ws.addEventListener("close", function () {
        if (presenceEl) {
          presenceEl.textContent = "Live updates disconnected";
        }
      });
    }

    connect();
  }

  // ---- v0.5: Sovereign AI Copilot Panel on /tickets/{id} ----
  function initCopilot() {
    const panel = document.getElementById("ai-copilot-panel");
    if (!panel) {
      return;
    }
    const ticketId = panel.getAttribute("data-ticket-id");
    const entityId = panel.getAttribute("data-entity-id");
    const outputEl = document.getElementById("ai-copilot-output");
    const badgesEl = document.getElementById("ai-copilot-badges");
    const citationsEl = document.getElementById("ai-copilot-citations");
    const buttons = Array.from(panel.querySelectorAll("[data-ai-action]"));

    function addBadge(parent, text, cls) {
      const span = document.createElement("span");
      span.className = "badge " + cls;
      span.textContent = text;
      parent.appendChild(span);
    }

    async function invoke(action) {
      if (outputEl) {
        outputEl.textContent = "Running Sovereign AI (" + action + ")...";
      }
      if (badgesEl) {
        badgesEl.replaceChildren();
      }
      if (citationsEl) {
        citationsEl.replaceChildren();
      }

      try {
        const resp = await fetch("/api/v1/ai/copilot", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ticket_id: ticketId,
            entity_id: entityId,
            action: action,
            prompt: ""
          })
        });
        const data = await resp.json();
        if (!resp.ok) {
          if (outputEl) {
            outputEl.textContent = "Copilot error: " + (data.error || ("HTTP " + resp.status));
          }
          return;
        }
        if (outputEl) {
          outputEl.textContent = data.output || "";
        }
        if (badgesEl) {
          addBadge(
            badgesEl,
            data.sovereign_local ? "Sovereign Local (" + data.model + ")" : "Hybrid Cloud (" + data.model + ")",
            data.sovereign_local ? "badge-sovereign" : "badge-medium"
          );
          if (data.cache_hit) {
            addBadge(badgesEl, "ACL Cache Hit", "sla-ontrack");
          }
          if (data.redacted_secrets > 0) {
            addBadge(badgesEl, "SecretGuard Redacted: " + data.redacted_secrets, "sla-atrisk");
          }
        }
        if (citationsEl && Array.isArray(data.citations) && data.citations.length > 0) {
          const label = document.createElement("span");
          label.className = "muted";
          label.textContent = "Verifiable ACL Citations: ";
          citationsEl.appendChild(label);
          data.citations.forEach(function (c) {
            const a = document.createElement("a");
            a.href = "/kb?q=" + encodeURIComponent(c.slug);
            a.className = "badge";
            a.textContent = c.title + " [" + c.visibility + "]";
            citationsEl.appendChild(a);
          });
        }
      } catch (_err) {
        if (outputEl) {
          outputEl.textContent = "Copilot request failed.";
        }
      }
    }

    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const action = btn.getAttribute("data-ai-action");
        if (action) {
          invoke(action);
        }
      });
    });
  }

  // ---- v0.5: Live KB Deflection on /portal ----
  function initPortalDeflection() {
    const titleInput = document.getElementById("title");
    const box = document.getElementById("portal-kb-deflection");
    const list = document.getElementById("portal-kb-deflection-list");
    if (!titleInput || !box || !list) {
      return;
    }
    const urlBase = box.getAttribute("data-deflect-url") || "/api/v1/kb/deflect";
    let timer = null;
    let seq = 0;

    async function refresh() {
      const q = (titleInput.value || "").trim();
      if (q.length < 3) {
        box.classList.add("hidden");
        list.replaceChildren();
        return;
      }
      const mine = ++seq;
      try {
        const resp = await fetch(urlBase + "?q=" + encodeURIComponent(q) + "&limit=4", {
          credentials: "same-origin",
          headers: { Accept: "application/json" }
        });
        if (!resp.ok || mine !== seq) {
          return;
        }
        const items = await resp.json();
        list.replaceChildren();
        if (!Array.isArray(items) || items.length === 0) {
          box.classList.add("hidden");
          return;
        }
        items.forEach(function (art) {
          const li = document.createElement("li");
          const link = document.createElement("a");
          link.href = "/kb?q=" + encodeURIComponent(art.slug);
          link.textContent = art.title;
          const snip = document.createElement("div");
          snip.className = "muted";
          snip.textContent = art.snippet || "";
          li.appendChild(link);
          li.appendChild(snip);
          list.appendChild(li);
        });
        box.classList.remove("hidden");
      } catch (_err) {
        // Silently degrade if KB module is disabled
      }
    }

    titleInput.addEventListener("input", function () {
      window.clearTimeout(timer);
      timer = window.setTimeout(refresh, 250);
    });
  }

  initConsoleSearch();
  initLive();
  initCopilot();
  initPortalDeflection();
})();
