(function () {
  "use strict";

  // Replaces the children of `target` with the nodes of an HTML fragment fetched
  // from our own origin. The markup is parsed by DOMParser into an inert document
  // and nodes are moved over, so no string is ever interpreted as live HTML.
  async function fetchFragment(url, signal) {
    const opts = { credentials: "same-origin", headers: { Accept: "text/html" } };
    if (signal) {
      opts.signal = signal;
    }
    const resp = await fetch(url, opts);
    if (
      resp.status === 401 ||
      (resp.redirected && new URL(resp.url, window.location.origin).pathname === "/login")
    ) {
      window.location.assign("/login");
      const err = new Error("session expired");
      err.name = "SessionExpiredError";
      throw err;
    }
    if (!resp.ok) {
      throw new Error("fragment request failed: " + resp.status);
    }
    const text = await resp.text();
    return new DOMParser().parseFromString(text, "text/html");
  }

  // ---- Theme switcher (light / dark with system default) ----
  function initTheme() {
    const STORAGE_KEY = "ferrum-theme";
    const rootEl = document.documentElement;
    const toggleBtn = document.getElementById("theme-toggle");

    function systemPrefersDark() {
      return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    }

    function applyTheme(theme) {
      if (theme === "dark" || theme === "light") {
        rootEl.setAttribute("data-theme", theme);
      } else {
        rootEl.removeAttribute("data-theme");
      }
      if (toggleBtn) {
        const isDark = theme === "dark" || (!theme && systemPrefersDark());
        toggleBtn.textContent = isDark ? "Light" : "Dark";
        toggleBtn.setAttribute("aria-pressed", isDark ? "true" : "false");
      }
    }

    let saved = null;
    try {
      saved = window.localStorage.getItem(STORAGE_KEY);
    } catch (_err) {
      saved = null;
    }
    applyTheme(saved);

    if (toggleBtn) {
      toggleBtn.addEventListener("click", function () {
        const current = rootEl.getAttribute("data-theme");
        const isDark = current === "dark" || (!current && systemPrefersDark());
        const next = isDark ? "light" : "dark";
        try {
          window.localStorage.setItem(STORAGE_KEY, next);
        } catch (_err) {
          // Storage disabled; apply for current session only.
        }
        applyTheme(next);
      });
    }
  }

  // ---- Active navigation highlight & responsive mobile menu ----
  function initNav() {
    const nav = document.getElementById("navbar-menu");
    const toggle = document.getElementById("nav-toggle");
    if (toggle && nav) {
      toggle.addEventListener("click", function () {
        const open = nav.classList.toggle("is-open");
        toggle.setAttribute("aria-expanded", open ? "true" : "false");
      });
    }
    if (!nav) {
      return;
    }
    const path = window.location.pathname || "/";
    const links = Array.from(nav.querySelectorAll("a[href]"));
    let best = null;
    let bestLen = -1;
    links.forEach(function (link) {
      const href = link.getAttribute("href");
      if (!href || href === "/") {
        return;
      }
      if (path === href || path.startsWith(href + "/")) {
        if (href.length > bestLen) {
          best = link;
          bestLen = href.length;
        }
      }
    });
    if (best) {
      best.classList.add("nav-active");
      best.setAttribute("aria-current", "page");
    }
  }

  // ---- Keyboard shortcuts: '/' search, '?' help dialog, 'g <key>' chord nav ----
  function initShortcuts() {
    const dialog = document.getElementById("shortcuts-dialog");
    const triggerBtn = document.getElementById("shortcuts-trigger");
    const closeBtn = document.getElementById("shortcuts-close");
    const nav = document.getElementById("navbar-menu");
    const chordRoutes = {
      t: "/tickets",
      p: "/portal",
      k: "/kb",
      c: "/cmdb",
      w: "/workflows",
      f: "/forms",
      v: "/vault",
      s: "/admin/siem",
      a: "/admin/audit"
    };
    let chordArmed = false;
    let chordTimer = null;

    function clearChord() {
      chordArmed = false;
      window.clearTimeout(chordTimer);
      chordTimer = null;
    }

    function isDialogOpen() {
      return Boolean(dialog && dialog.hasAttribute("open"));
    }

    function openDialog() {
      if (!dialog || isDialogOpen()) {
        return;
      }
      if (typeof dialog.showModal === "function") {
        dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
    }

    function closeDialog() {
      if (!dialog || !isDialogOpen()) {
        return;
      }
      if (typeof dialog.close === "function") {
        dialog.close();
      } else {
        dialog.removeAttribute("open");
      }
    }

    if (triggerBtn) {
      triggerBtn.addEventListener("click", openDialog);
    }
    if (closeBtn) {
      closeBtn.addEventListener("click", closeDialog);
    }
    if (dialog) {
      dialog.addEventListener("click", function (ev) {
        if (ev.target === dialog) {
          closeDialog();
        }
      });
    }

    document.addEventListener("keydown", function (ev) {
      const target = ev.target;
      const isEditable =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      if (ev.key === "Escape") {
        clearChord();
        if (isDialogOpen()) {
          closeDialog();
          return;
        }
        if (target && target.matches && target.matches('input[type="search"]')) {
          target.blur();
        }
        return;
      }

      if (isEditable || ev.ctrlKey || ev.metaKey || ev.altKey) {
        clearChord();
        return;
      }

      if (ev.key === "?") {
        clearChord();
        ev.preventDefault();
        if (isDialogOpen()) {
          closeDialog();
        } else {
          openDialog();
        }
        return;
      }

      if (isDialogOpen()) {
        return;
      }

      if (chordArmed) {
        const key = ev.key.toLowerCase();
        clearChord();
        const dest = chordRoutes[key];
        if (dest && nav) {
          const link = nav.querySelector('a[href="' + dest + '"]');
          if (link) {
            ev.preventDefault();
            window.location.assign(link.getAttribute("href"));
          }
        }
        return;
      }

      if (ev.key === "g") {
        chordArmed = true;
        chordTimer = window.setTimeout(clearChord, 1000);
        return;
      }

      if (ev.key === "/") {
        const search = document.querySelector('input[type="search"]');
        if (search) {
          ev.preventDefault();
          search.focus();
          search.select();
        }
      }
    });
  }

  // ---- Progressive confirmation dialog on destructive/one-time POST forms ----
  function initConfirmForms() {
    document.addEventListener("submit", function (ev) {
      const form = ev.target;
      if (!form || form.tagName !== "FORM") {
        return;
      }
      const msg = form.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        ev.preventDefault();
      }
    });
  }

  // ---- Double-submit protection on POST forms ----
  function initDoubleSubmitGuard() {
    function resetForm(form) {
      delete form.dataset.submitting;
      const busyBtns = form.querySelectorAll('[aria-busy="true"]');
      busyBtns.forEach(function (btn) {
        btn.removeAttribute("aria-busy");
        btn.classList.remove("is-loading");
      });
    }

    document.addEventListener("submit", function (ev) {
      if (ev.defaultPrevented) {
        return;
      }
      const form = ev.target;
      if (!form || form.tagName !== "FORM") {
        return;
      }
      if ((form.getAttribute("method") || "").toLowerCase() !== "post") {
        return;
      }
      if (form.hasAttribute("data-allow-multi-submit")) {
        return;
      }
      if (form.dataset.submitting === "1") {
        ev.preventDefault();
        return;
      }
      form.dataset.submitting = "1";
      const btn = ev.submitter || form.querySelector('button[type="submit"], input[type="submit"]');
      if (btn) {
        btn.setAttribute("aria-busy", "true");
        btn.classList.add("is-loading");
      }
      window.setTimeout(function () {
        resetForm(form);
      }, 3000);
    });

    window.addEventListener("pageshow", function () {
      document.querySelectorAll("form").forEach(resetForm);
    });
  }

  // ---- Copy-to-clipboard buttons on .code-preview blocks ----
  function initCodeCopy() {
    const blocks = Array.from(document.querySelectorAll("pre.code-preview"));
    blocks.forEach(function (pre) {
      if (!pre.parentNode || pre.parentNode.classList.contains("code-block-wrap")) {
        return;
      }
      const wrap = document.createElement("div");
      wrap.className = "code-block-wrap";
      pre.parentNode.insertBefore(wrap, pre);
      wrap.appendChild(pre);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-sm btn-copy";
      btn.setAttribute("aria-label", "Copy to clipboard");
      btn.textContent = "Copy";

      let resetTimer = null;
      btn.addEventListener("click", async function () {
        window.clearTimeout(resetTimer);
        try {
          if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
            throw new Error("clipboard unavailable");
          }
          await navigator.clipboard.writeText(pre.textContent || "");
          btn.textContent = "Copied";
        } catch (_err) {
          btn.textContent = "Copy failed";
        }
        resetTimer = window.setTimeout(function () {
          btn.textContent = "Copy";
        }, 1500);
      });

      wrap.appendChild(btn);
    });
  }

  // ---- Accessible toast notifications ----
  function showToast(message) {
    const region = document.getElementById("toast-region");
    if (!region || !message) {
      return;
    }
    const toast = document.createElement("div");
    toast.className = "toast";
    toast.setAttribute("role", "status");

    const text = document.createElement("span");
    text.textContent = message;

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "toast-close";
    closeBtn.setAttribute("aria-label", "Dismiss notification");
    closeBtn.textContent = "\u00d7";

    let dismissTimer = null;
    function dismiss() {
      window.clearTimeout(dismissTimer);
      toast.remove();
    }

    closeBtn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      dismiss();
    });
    toast.addEventListener("click", dismiss);

    toast.appendChild(text);
    toast.appendChild(closeBtn);
    region.appendChild(toast);

    while (region.children.length > 4) {
      region.removeChild(region.firstElementChild);
    }

    dismissTimer = window.setTimeout(dismiss, 5000);
  }

  // ---- Technician console: live search, filters and quick views ----
  function initConsoleSearch() {
    const form = document.getElementById("ticket-filters");
    const tbody = document.getElementById("ticket-rows");
    if (!form || !tbody) {
      return null;
    }
    const rowsUrl = form.getAttribute("data-rows-url") || "/tickets/rows";
    const viewInput = document.getElementById("view-input");
    const countEl = document.getElementById("matching-tickets-count");
    const resetBtn = document.getElementById("reset-filters-btn");
    const pills = Array.from(document.querySelectorAll(".pill-tabs .pill"));
    let timer = null;
    let sequence = 0;
    let activeController = null;

    function currentQuery() {
      const params = new URLSearchParams();
      new FormData(form).forEach(function (value, key) {
        if (typeof value === "string" && value !== "") {
          params.set(key, value);
        }
      });
      return params;
    }

    function updateMatchingCount(rows) {
      if (!countEl) {
        return;
      }
      const isEmptyRow = rows.length === 1 && rows[0].querySelector("td[colspan]") !== null;
      countEl.textContent = String(isEmptyRow ? 0 : rows.length);
    }

    async function refresh() {
      const mine = ++sequence;
      if (activeController) {
        activeController.abort();
      }
      activeController = typeof AbortController === "function" ? new AbortController() : null;
      const signal = activeController ? activeController.signal : undefined;
      const params = currentQuery();
      tbody.classList.add("is-loading");
      tbody.setAttribute("aria-busy", "true");
      try {
        const doc = await fetchFragment(rowsUrl + "?" + params.toString(), signal);
        if (mine !== sequence) {
          return; // a newer request superseded this one
        }
        const rows = Array.from(doc.querySelectorAll("tbody > tr"));
        tbody.replaceChildren(...rows);
        updateMatchingCount(rows);
        const qs = params.toString();
        window.history.replaceState(null, "", qs ? "/tickets?" + qs : "/tickets");
      } catch (err) {
        if (
          (err && err.name === "AbortError") ||
          (err && err.name === "SessionExpiredError")
        ) {
          return;
        }
        showToast("Unable to refresh ticket queue. Please retry or reload.");
      } finally {
        if (mine === sequence) {
          activeController = null;
          tbody.classList.remove("is-loading");
          tbody.removeAttribute("aria-busy");
        }
      }
    }

    function schedule(delayMs) {
      window.clearTimeout(timer);
      timer = window.setTimeout(refresh, typeof delayMs === "number" ? delayMs : 250);
    }

    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      refresh();
    });
    form.addEventListener("input", function () {
      schedule(250);
    });
    form.addEventListener("change", function () {
      schedule(250);
    });

    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        const searchInput = form.querySelector('input[name="q"]');
        if (searchInput) {
          searchInput.value = "";
        }
        ["status", "priority", "kind"].forEach(function (name) {
          const sel = form.querySelector('select[name="' + name + '"]');
          if (sel) {
            sel.value = "";
          }
        });
        if (viewInput) {
          viewInput.value = "all";
        }
        pills.forEach(function (p) {
          p.classList.toggle("pill-active", p.getAttribute("data-view") === "all");
        });
        refresh();
      });
    }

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

    return { scheduleRefresh: schedule };
  }

  // ---- Live updates over /ws ----
  const root = document.querySelector("[data-ws-room]");

  function initLive(consoleSearch) {
    if (!root) {
      return;
    }
    const room = root.getAttribute("data-ws-room") || "";
    const isTicketRoom = room.startsWith("ticket:");
    const presenceEl = document.getElementById("live-presence");
    const feedEl = document.getElementById("live-events");
    const cardsEl = document.getElementById("portal-cards");
    const isPortal = Boolean(cardsEl) || root.getAttribute("data-portal-view") === "true";
    const collisionEl = document.getElementById("collision-banner");
    const refreshBannerEl = document.getElementById("timeline-refresh-banner");
    const followupsEl = document.getElementById("ticket-followups-list");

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

    function updateCollisionBanner(activeUsers) {
      if (!isTicketRoom || !collisionEl) {
        return;
      }
      if (activeUsers.length >= 2) {
        collisionEl.textContent =
          "Multiple viewers active: " + activeUsers.join(", ") + " \u2014 coordinate before replying";
        collisionEl.classList.remove("hidden");
      } else {
        collisionEl.classList.add("hidden");
        collisionEl.replaceChildren();
      }
    }

    function showTimelineRefreshBanner(summary) {
      if (!isTicketRoom || !refreshBannerEl) {
        return;
      }
      const row = document.createElement("div");
      row.className = "alert-banner-row";
      const label = document.createElement("span");
      label.textContent = summary;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-primary btn-sm";
      btn.textContent = "Reload timeline";
      btn.addEventListener("click", function () {
        window.location.reload();
      });
      row.appendChild(label);
      row.appendChild(btn);
      refreshBannerEl.replaceChildren(row);
      refreshBannerEl.classList.remove("hidden");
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

    // Re-fetch the current ticket page via DOMParser so server-side RBAC and
    // ticket:read_private isolation stay authoritative on inline followup updates.
    let followupsTimer = null;
    function refreshFollowups(fallbackSummary) {
      if (!isTicketRoom || !followupsEl) {
        if (!isPortal && fallbackSummary) {
          showTimelineRefreshBanner(fallbackSummary);
        }
        return;
      }
      window.clearTimeout(followupsTimer);
      followupsTimer = window.setTimeout(async function () {
        try {
          const doc = await fetchFragment(window.location.pathname);
          const fresh = doc.getElementById("ticket-followups-list");
          if (fresh) {
            followupsEl.replaceChildren(...Array.from(fresh.childNodes));
          } else if (!isPortal && fallbackSummary) {
            showTimelineRefreshBanner(fallbackSummary);
          }
        } catch (_err) {
          if (!isPortal && fallbackSummary) {
            showTimelineRefreshBanner(fallbackSummary);
          }
        }
      }, 300);
    }

    function setPresence(stateClass, text) {
      if (!presenceEl) {
        return;
      }
      const dot = document.createElement("span");
      dot.className = "status-dot " + stateClass;
      dot.setAttribute("aria-hidden", "true");
      presenceEl.replaceChildren(dot, document.createTextNode(text));
    }

    let retryMs = 1000;
    let reconnectTimer = null;
    let closedByPage = false;

    window.addEventListener("beforeunload", function () {
      closedByPage = true;
      window.clearTimeout(reconnectTimer);
    });

    function connect() {
      setPresence("status-dot-warn", "Connecting...");
      const ws = new WebSocket(wsUrl);
      ws.addEventListener("open", function () {
        retryMs = 1000;
        setPresence("status-dot-ok", "Live updates connected");
      });
      ws.addEventListener("message", function (ev) {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "presence_changed") {
            if (!isPortal) {
              const activeUsers = Array.isArray(msg.active_users) ? msg.active_users : [];
              const users = activeUsers.join(", ");
              setPresence("status-dot-ok", "Active viewers: " + (users || "none"));
              updateCollisionBanner(activeUsers);
            }
          } else if (msg.type === "ticket_followup_added") {
            const tag = msg.is_private ? "[Private] " : "";
            const line = tag + "New followup by " + msg.author_name;
            refreshCards();
            if (!isPortal) {
              appendStatusLine(line);
              showToast(line);
            }
            refreshFollowups(isPortal ? null : line);
          } else if (msg.type === "ticket_updated") {
            const line = "Ticket status updated to " + msg.status;
            refreshCards();
            if (room === "tickets" && consoleSearch) {
              consoleSearch.scheduleRefresh(300);
            }
            if (!isPortal) {
              appendStatusLine(line);
              showToast(line);
              showTimelineRefreshBanner(line);
            }
          } else if (msg.type === "ticket_created") {
            const line = "New ticket created: " + msg.title + " (" + msg.priority + ")";
            refreshCards();
            if (room === "tickets" && consoleSearch) {
              consoleSearch.scheduleRefresh(300);
            }
            if (!isPortal) {
              appendStatusLine(line);
              showToast(line);
            }
          }
        } catch (_err) {
          // Ignore malformed frames
        }
      });
      ws.addEventListener("close", function () {
        if (closedByPage) {
          return;
        }
        setPresence("status-dot-off", "Reconnecting...");
        const wait = retryMs;
        retryMs = Math.min(retryMs * 2, 30000);
        window.clearTimeout(reconnectTimer);
        reconnectTimer = window.setTimeout(connect, wait);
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

    let inFlight = false;

    async function invoke(action, clickedBtn) {
      if (inFlight) {
        return;
      }
      inFlight = true;
      buttons.forEach(function (b) {
        b.disabled = true;
      });
      if (clickedBtn) {
        clickedBtn.setAttribute("aria-busy", "true");
      }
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
      } finally {
        inFlight = false;
        buttons.forEach(function (b) {
          b.disabled = false;
          b.removeAttribute("aria-busy");
        });
      }
    }

    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const action = btn.getAttribute("data-ai-action");
        if (action) {
          invoke(action, btn);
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

  initTheme();
  initNav();
  initShortcuts();
  initConfirmForms();
  initDoubleSubmitGuard();
  initCodeCopy();
  const consoleSearch = initConsoleSearch();
  initLive(consoleSearch);
  initCopilot();
  initPortalDeflection();
})();
