(function () {
  "use strict";

  const root = document.querySelector("[data-ws-room]");
  if (!root) {
    return;
  }

  const room = root.getAttribute("data-ws-room");
  const presenceEl = document.getElementById("live-presence");
  const feedEl = document.getElementById("live-events");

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
        } else if (msg.type === "ticket_updated") {
          appendStatusLine("Ticket status updated to " + msg.status);
        } else if (msg.type === "ticket_created") {
          appendStatusLine("New ticket created: " + msg.title + " (" + msg.priority + ")");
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
})();
