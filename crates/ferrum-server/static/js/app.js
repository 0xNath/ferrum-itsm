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
      const parentGroup = best.closest("details.nav-group");
      if (parentGroup) {
        parentGroup.classList.add("nav-group-active");
      }
    }

    const groups = Array.from(nav.querySelectorAll("details.nav-group"));
    groups.forEach(function (group) {
      group.addEventListener("toggle", function () {
        if (!group.open) {
          return;
        }
        groups.forEach(function (other) {
          if (other !== group) {
            other.removeAttribute("open");
          }
        });
      });
    });

    document.addEventListener("click", function (ev) {
      if (!nav.contains(ev.target)) {
        groups.forEach(function (g) {
          g.removeAttribute("open");
        });
      }
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        groups.forEach(function (g) {
          g.removeAttribute("open");
        });
      }
    });
  }

  // ---- Keyboard shortcuts: '/' / Ctrl+K search, '?' help dialog, 'g <key>' chord nav ----
  function initShortcuts() {
    const dialog = document.getElementById("shortcuts-dialog");
    const triggerBtn = document.getElementById("shortcuts-trigger");
    const closeBtn = document.getElementById("shortcuts-close");
    const searchDialog = document.getElementById("quick-search-dialog");
    const searchCloseBtn = document.getElementById("quick-search-close");
    const searchForm = document.getElementById("quick-search-form");
    const searchInput = document.getElementById("quick-search-input");
    const searchTicketsBtn = document.getElementById("quick-search-tickets-btn");
    const searchKbBtn = document.getElementById("quick-search-kb-btn");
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
      e: "/admin/entities",
      u: "/admin/users",
      r: "/admin/roles",
      a: "/admin/audit"
    };
    let chordArmed = false;
    let chordTimer = null;
    let suppressLeadingSlashUntil = 0;

    if (searchInput) {
      searchInput.addEventListener("input", function () {
        if (Date.now() < suppressLeadingSlashUntil && searchInput.value === "/") {
          searchInput.value = "";
          suppressLeadingSlashUntil = 0;
        }
      });
    }

    function clearChord() {
      chordArmed = false;
      window.clearTimeout(chordTimer);
      chordTimer = null;
    }

    function isElOpen(el) {
      return Boolean(el && el.hasAttribute("open"));
    }

    function isDialogOpen() {
      return isElOpen(dialog) || isElOpen(searchDialog);
    }

    function showDialogEl(el) {
      if (!el || isElOpen(el)) {
        return;
      }
      if (typeof el.showModal === "function") {
        el.showModal();
      } else {
        el.setAttribute("open", "");
      }
    }

    function closeDialogEl(el) {
      if (!el || !isElOpen(el)) {
        return;
      }
      if (typeof el.close === "function") {
        el.close();
      } else {
        el.removeAttribute("open");
      }
    }

    function syncShortcutRows() {
      if (!dialog) {
        return;
      }
      const rows = Array.from(dialog.querySelectorAll("[data-shortcut-route]"));
      rows.forEach(function (row) {
        const route = row.getAttribute("data-shortcut-route");
        const allowed = Boolean(route && nav && nav.querySelector('a[href="' + route + '"]'));
        row.classList.toggle("hidden", !allowed);
      });
    }

    function openDialog() {
      syncShortcutRows();
      showDialogEl(dialog);
    }

    function closeDialog() {
      closeDialogEl(dialog);
    }

    function focusSearchInput(el, clearInput) {
      if (!el) {
        return;
      }
      if (clearInput) {
        el.value = "";
      }
      window.setTimeout(function () {
        if (clearInput && el.value === "/") {
          el.value = "";
        }
        if (typeof el.scrollIntoView === "function") {
          el.scrollIntoView({ block: "center" });
        }
        el.focus();
        if (typeof el.select === "function") {
          el.select();
        }
      }, 0);
    }

    function openQuickSearch(clearInput) {
      const hasTickets = Boolean(nav && nav.querySelector('a[href="/tickets"]'));
      const hasKb = Boolean(nav && nav.querySelector('a[href="/kb"]'));
      if (!hasTickets && !hasKb) {
        return;
      }
      if (searchTicketsBtn) {
        searchTicketsBtn.classList.toggle("hidden", !hasTickets);
      }
      if (searchKbBtn) {
        searchKbBtn.classList.toggle("hidden", !hasKb);
      }
      if (searchForm) {
        searchForm.setAttribute("action", hasTickets ? "/tickets" : "/kb");
      }
      if (clearInput && searchInput) {
        suppressLeadingSlashUntil = Date.now() + 250;
        searchInput.value = "";
      }
      window.setTimeout(function () {
        showDialogEl(searchDialog);
        focusSearchInput(searchInput, clearInput);
      }, 0);
    }

    function triggerSearch(clearInput) {
      clearChord();
      closeDialogEl(dialog);
      const inlineSearch = document.querySelector('#main-content input[type="search"]');
      if (inlineSearch) {
        focusSearchInput(inlineSearch, false);
        return;
      }
      openQuickSearch(Boolean(clearInput));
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
    if (searchCloseBtn) {
      searchCloseBtn.addEventListener("click", function () {
        closeDialogEl(searchDialog);
      });
    }
    if (searchDialog) {
      searchDialog.addEventListener("click", function (ev) {
        if (ev.target === searchDialog) {
          closeDialogEl(searchDialog);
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
        if (isElOpen(searchDialog)) {
          closeDialogEl(searchDialog);
          return;
        }
        if (isElOpen(dialog)) {
          closeDialog();
          return;
        }
        if (target && target.matches && target.matches('input[type="search"]')) {
          target.blur();
        }
        return;
      }

      if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        triggerSearch(false);
        return;
      }

      if (isEditable || ev.ctrlKey || ev.metaKey || ev.altKey) {
        clearChord();
        return;
      }

      if (ev.key === "?") {
        clearChord();
        closeDialogEl(searchDialog);
        ev.preventDefault();
        if (isElOpen(dialog)) {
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

      if (ev.key === "/" || ev.code === "NumpadDivide") {
        ev.preventDefault();
        ev.stopPropagation();
        triggerSearch(true);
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
  function bindClipboardButton(btn, readText) {
    let resetTimer = null;
    btn.addEventListener("click", async function () {
      window.clearTimeout(resetTimer);
      try {
        if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
          throw new Error("clipboard unavailable");
        }
        await navigator.clipboard.writeText(readText() || "");
        btn.textContent = "Copied";
      } catch (_err) {
        btn.textContent = "Copy failed";
      }
      resetTimer = window.setTimeout(function () {
        btn.textContent = "Copy";
      }, 1500);
    });
  }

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
      bindClipboardButton(btn, function () {
        return pre.textContent;
      });
      wrap.appendChild(btn);
    });

    const dataButtons = Array.from(document.querySelectorAll("button[data-copy-text]"));
    dataButtons.forEach(function (btn) {
      bindClipboardButton(btn, function () {
        return btn.getAttribute("data-copy-text");
      });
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
    const insertRow = document.getElementById("ai-copilot-insert-row");
    const insertBtn = document.getElementById("ai-copilot-insert-btn");
    const followupBody = document.getElementById("body");
    const buttons = Array.from(panel.querySelectorAll("[data-ai-action]"));

    function setActiveAction(clickedBtn) {
      if (!clickedBtn) {
        return;
      }
      buttons.forEach(function (b) {
        const active = b === clickedBtn;
        b.classList.toggle("btn-primary", active);
        b.classList.toggle("btn-secondary", !active);
        b.setAttribute("aria-pressed", active ? "true" : "false");
      });
    }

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
      setActiveAction(clickedBtn);
      buttons.forEach(function (b) {
        b.disabled = true;
      });
      if (clickedBtn) {
        clickedBtn.setAttribute("aria-busy", "true");
      }
      if (outputEl) {
        outputEl.textContent = "Running Sovereign AI (" + action + ")...";
      }
      if (insertRow) {
        insertRow.classList.add("hidden");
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
        if (insertRow && data.output) {
          insertRow.classList.remove("hidden");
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

    if (insertBtn && outputEl && followupBody) {
      insertBtn.addEventListener("click", function () {
        const text = (outputEl.textContent || "").trim();
        if (!text) {
          return;
        }
        followupBody.value = followupBody.value ? followupBody.value + "\n\n" + text : text;
        followupBody.scrollIntoView({ block: "center" });
        followupBody.focus();
      });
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

  // ---- Wave 1: Create Ticket Modal on /tickets & Secret Payload Mask on /vault ----
  function initCreateTicketModal() {
    const dialog = document.getElementById("create-ticket-dialog");
    const openBtn = document.getElementById("open-create-ticket-btn");
    const closeBtn = document.getElementById("create-ticket-close");
    if (!dialog || !openBtn) {
      return;
    }
    function openModal() {
      if (dialog.hasAttribute("open")) {
        return;
      }
      if (typeof dialog.showModal === "function") {
        dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
      const titleInput = dialog.querySelector("#title");
      if (titleInput) {
        window.setTimeout(function () {
          titleInput.focus();
        }, 0);
      }
    }
    function closeModal() {
      if (!dialog.hasAttribute("open")) {
        return;
      }
      if (typeof dialog.close === "function") {
        dialog.close();
      } else {
        dialog.removeAttribute("open");
      }
    }
    openBtn.addEventListener("click", openModal);
    if (closeBtn) {
      closeBtn.addEventListener("click", closeModal);
    }
    dialog.addEventListener("click", function (ev) {
      if (ev.target === dialog) {
        closeModal();
      }
    });
  }

  function initVaultMaskToggle() {
    const input = document.getElementById("vault-plaintext");
    const toggle = document.getElementById("vault-plaintext-toggle");
    if (!input || !toggle) {
      return;
    }
    toggle.addEventListener("click", function () {
      const hidden = input.getAttribute("type") === "password";
      input.setAttribute("type", hidden ? "text" : "password");
      toggle.textContent = hidden ? "Hide" : "Show";
      toggle.setAttribute("aria-pressed", hidden ? "true" : "false");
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
          snip.textContent = cleanMarkdownSnippet(art.snippet || "");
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

  // ---- Pure-DOM Markdown renderer & KB article reader dialog ----
  function cleanMarkdownSnippet(raw) {
    return String(raw || "")
      .replace(/^#{1,6}\s+([^\n]+)$/gm, function (_m, heading) {
        const cleanHeading = heading.trim();
        if (/[:.!?…]$/.test(cleanHeading)) {
          return cleanHeading;
        }
        return cleanHeading + ":";
      })
      .replace(/::+/g, ":")
      .replace(/\*\*([^*]+)\*\*/g, "$1")
      .replace(/`([^`]+)`/g, "$1")
      .replace(/\s+/g, " ")
      .trim();
  }

  function appendInlineMarkdown(parent, text) {
    const pattern = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*)/g;
    let cursor = 0;
    let match;
    while ((match = pattern.exec(text)) !== null) {
      if (match.index > cursor) {
        parent.appendChild(document.createTextNode(text.slice(cursor, match.index)));
      }
      const token = match[0];
      if (token.startsWith("`") && token.endsWith("`")) {
        const code = document.createElement("code");
        code.textContent = token.slice(1, -1);
        parent.appendChild(code);
      } else if (token.startsWith("**") && token.endsWith("**")) {
        const strong = document.createElement("strong");
        strong.textContent = token.slice(2, -2);
        parent.appendChild(strong);
      } else if (token.startsWith("*") && token.endsWith("*")) {
        const em = document.createElement("em");
        em.textContent = token.slice(1, -1);
        parent.appendChild(em);
      }
      cursor = pattern.lastIndex;
    }
    if (cursor < text.length) {
      parent.appendChild(document.createTextNode(text.slice(cursor)));
    }
  }

  function renderMarkdownInto(container, markdownText) {
    const frag = document.createDocumentFragment();
    const lines = String(markdownText || "").replace(/\r\n/g, "\n").split("\n");
    let listEl = null;
    let listTag = null;
    let inFence = false;
    let fenceLines = [];

    function flushList() {
      if (listEl) {
        frag.appendChild(listEl);
        listEl = null;
        listTag = null;
      }
    }

    lines.forEach(function (line) {
      const trimmed = line.trim();
      if (trimmed.startsWith("```")) {
        flushList();
        if (!inFence) {
          inFence = true;
          fenceLines = [];
        } else {
          inFence = false;
          const pre = document.createElement("pre");
          pre.className = "md-code-block";
          const code = document.createElement("code");
          code.textContent = fenceLines.join("\n");
          pre.appendChild(code);
          frag.appendChild(pre);
          fenceLines = [];
        }
        return;
      }
      if (inFence) {
        fenceLines.push(line);
        return;
      }
      if (!trimmed) {
        flushList();
        return;
      }
      const headingMatch = /^(#{1,3})\s+(.+)$/.exec(trimmed);
      if (headingMatch) {
        flushList();
        const level = Math.min(4, headingMatch[1].length + 1);
        const h = document.createElement("h" + level);
        appendInlineMarkdown(h, headingMatch[2]);
        frag.appendChild(h);
        return;
      }
      if (/^[-*]\s+/.test(trimmed)) {
        if (listTag !== "ul") {
          flushList();
          listTag = "ul";
          listEl = document.createElement("ul");
        }
        const li = document.createElement("li");
        appendInlineMarkdown(li, trimmed.replace(/^[-*]\s+/, ""));
        listEl.appendChild(li);
        return;
      }
      if (/^\d+\.\s+/.test(trimmed)) {
        if (listTag !== "ol") {
          flushList();
          listTag = "ol";
          listEl = document.createElement("ol");
        }
        const li = document.createElement("li");
        appendInlineMarkdown(li, trimmed.replace(/^\d+\.\s+/, ""));
        listEl.appendChild(li);
        return;
      }
      flushList();
      const p = document.createElement("p");
      appendInlineMarkdown(p, trimmed);
      frag.appendChild(p);
    });

    if (inFence && fenceLines.length > 0) {
      const pre = document.createElement("pre");
      pre.className = "md-code-block";
      const code = document.createElement("code");
      code.textContent = fenceLines.join("\n");
      pre.appendChild(code);
      frag.appendChild(pre);
    }
    flushList();
    container.replaceChildren(frag);
    container.classList.add("md-rendered");
  }

  function initKbMarkdownAndReader() {
    const blocks = Array.from(document.querySelectorAll('.md-source[data-md-render="true"]'));
    blocks.forEach(function (el) {
      const raw = el.textContent || "";
      el.setAttribute("data-raw-md", raw);
      renderMarkdownInto(el, raw);
    });

    const dialog = document.getElementById("kb-reader-dialog");
    const closeBtn = document.getElementById("kb-reader-close");
    const titleEl = document.getElementById("kb-reader-title");
    const metaEl = document.getElementById("kb-reader-meta");
    const tagsEl = document.getElementById("kb-reader-tags");
    const bodyEl = document.getElementById("kb-reader-body");
    if (!dialog || !bodyEl) {
      return;
    }

    function closeReader() {
      if (typeof dialog.close === "function" && dialog.open) {
        dialog.close();
      } else {
        dialog.removeAttribute("open");
      }
    }

    if (closeBtn) {
      closeBtn.addEventListener("click", closeReader);
    }
    dialog.addEventListener("click", function (ev) {
      if (ev.target === dialog) {
        closeReader();
      }
    });

    document.addEventListener("click", function (ev) {
      const btn = ev.target && ev.target.closest ? ev.target.closest("[data-kb-read-btn]") : null;
      if (!btn) {
        return;
      }
      const card = btn.closest(".kb-card");
      const srcEl = card ? card.querySelector(".md-source") : null;
      const raw = srcEl ? (srcEl.getAttribute("data-raw-md") || srcEl.textContent || "") : "";
      if (titleEl) {
        titleEl.textContent = btn.getAttribute("data-kb-title") || "Article";
      }
      if (metaEl) {
        metaEl.textContent = btn.getAttribute("data-kb-meta") || "";
      }
      if (tagsEl) {
        const tags = btn.getAttribute("data-kb-tags") || "";
        tagsEl.textContent = tags ? "Tags: " + tags : "";
      }
      renderMarkdownInto(bodyEl, raw);
      if (typeof dialog.showModal === "function" && !dialog.open) {
        dialog.showModal();
      } else {
        dialog.setAttribute("open", "");
      }
    });
  }

  // ---- CMDB Visual Dependency Topology SVG ----
  function initCmdbDepGraph() {
    const svg = document.getElementById("cmdb-dep-graph");
    if (!svg) {
      return;
    }
    const SVG_NS = "http://www.w3.org/2000/svg";
    let data = null;
    try {
      data = JSON.parse(svg.getAttribute("data-graph") || "null");
    } catch (_err) {
      data = null;
    }
    if (!data || !data.center) {
      return;
    }

    function svgEl(tag, attrs) {
      const el = document.createElementNS(SVG_NS, tag);
      if (attrs) {
        Object.keys(attrs).forEach(function (k) {
          el.setAttribute(k, String(attrs[k]));
        });
      }
      return el;
    }

    const upstream = Array.isArray(data.upstream) ? data.upstream : [];
    const downstream = Array.isArray(data.downstream) ? data.downstream : [];
    const rows = Math.max(1, upstream.length, downstream.length);
    const height = Math.max(180, rows * 68 + 40);
    const width = 760;
    const nodeW = 190;
    const nodeH = 48;
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);
    svg.replaceChildren();

    const defs = svgEl("defs");
    const marker = svgEl("marker", {
      id: "cmdb-arrow",
      viewBox: "0 0 10 10",
      refX: "9",
      refY: "5",
      markerWidth: "6",
      markerHeight: "6",
      orient: "auto-start-reverse"
    });
    marker.appendChild(svgEl("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: "#64748b" }));
    defs.appendChild(marker);
    svg.appendChild(defs);

    const cx = 285;
    const cy = Math.round(height / 2 - nodeH / 2);

    function drawNode(x, y, label, sub, href, isCenter) {
      const parent = href ? svgEl("a", { href: href }) : svgEl("g", {});
      const g = svgEl("g", {
        class: isCenter ? "wf-node wf-node-approval wf-node-selected" : "wf-node",
        transform: "translate(" + x + "," + y + ")"
      });
      g.appendChild(svgEl("rect", {
        width: nodeW,
        height: nodeH,
        rx: 8,
        ry: 8,
        class: "wf-node-box"
      }));
      const t = svgEl("text", { x: 10, y: 20, class: "wf-node-title" });
      t.textContent = label.length > 24 ? label.slice(0, 23) + "…" : label;
      g.appendChild(t);
      const s = svgEl("text", { x: 10, y: 37, class: "wf-node-sub" });
      s.textContent = sub.length > 26 ? sub.slice(0, 25) + "…" : sub;
      g.appendChild(s);
      parent.appendChild(g);
      svg.appendChild(parent);
    }

    function drawEdge(x1, y1, x2, y2, label) {
      const mx = (x1 + x2) / 2;
      svg.appendChild(svgEl("path", {
        d: "M " + x1 + " " + y1 + " C " + mx + " " + y1 + ", " + mx + " " + y2 + ", " + x2 + " " + y2,
        class: "wf-edge",
        "marker-end": "url(#cmdb-arrow)"
      }));
      if (label) {
        const bg = svgEl("rect", {
          x: mx - 34,
          y: (y1 + y2) / 2 - 12,
          width: 68,
          height: 15,
          rx: 4,
          ry: 4,
          class: "wf-edge-label-bg"
        });
        svg.appendChild(bg);
        const lbl = svgEl("text", {
          x: mx,
          y: (y1 + y2) / 2 - 1,
          "text-anchor": "middle",
          class: "wf-edge-label"
        });
        lbl.textContent = label;
        svg.appendChild(lbl);
      }
    }

    upstream.forEach(function (u, i) {
      const y = 20 + i * 68;
      drawEdge(cx, cy + nodeH / 2, 20 + nodeW, y + nodeH / 2, u.relation);
      drawNode(20, y, u.name, u.type_slug + " · " + u.criticality, "/cmdb/" + encodeURIComponent(u.id), false);
    });

    downstream.forEach(function (dItem, i) {
      const y = 20 + i * 68;
      drawEdge(cx + nodeW, cy + nodeH / 2, 550, y + nodeH / 2, dItem.relation);
      drawNode(550, y, dItem.name, dItem.type_slug + " · " + dItem.criticality, "/cmdb/" + encodeURIComponent(dItem.id), false);
    });

    drawNode(cx, cy, data.center.name, data.center.ci_type_slug + " · " + data.center.criticality, null, true);
  }

  initTheme();
  initNav();
  initShortcuts();
  initCreateTicketModal();
  initVaultMaskToggle();
  initConfirmForms();
  initDoubleSubmitGuard();
  initCodeCopy();
  const consoleSearch = initConsoleSearch();
  initLive(consoleSearch);
  initCopilot();
  initPortalDeflection();
  initKbMarkdownAndReader();
  initCmdbDepGraph();
})();
