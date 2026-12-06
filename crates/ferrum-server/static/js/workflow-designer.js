(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const NODE_W = 148;
  const NODE_H = 54;

  function svgEl(tag, attrs) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        el.setAttribute(k, String(attrs[k]));
      });
    }
    return el;
  }

  function nodeKindType(node) {
    if (!node || !node.kind) {
      return "Start";
    }
    return node.kind.type || "Start";
  }

  function nodeSubtitle(node) {
    const k = node.kind || {};
    switch (k.type) {
      case "Condition":
        return k.expr || "";
      case "Approval":
        return "Quorum " + k.quorum_required + "/" + k.total_approvers + " · " + k.approver_role;
      case "ParallelJoin":
        return "Join quorum: " + k.quorum;
      case "WebhookAction":
        return "HITL · " + k.action_name;
      case "FreezeCheck":
        return "CMDB + Freeze";
      case "End":
        return "Outcome: " + k.outcome;
      default:
        return k.type || "";
    }
  }

  function initDesigner() {
    const root = document.getElementById("wf-designer-root");
    const svg = document.getElementById("wf-svg-canvas");
    const select = document.getElementById("wf-template-select");
    const simBtn = document.getElementById("wf-simulate-btn");
    const ctxInput = document.getElementById("wf-ctx-json");
    const simStatus = document.getElementById("wf-sim-status");
    const traceList = document.getElementById("wf-trace-list");
    const inspector = document.getElementById("wf-node-inspector");

    if (!root || !svg || !select) {
      return;
    }

    let workflows = [];
    try {
      workflows = JSON.parse(root.getAttribute("data-workflows") || "[]");
    } catch (_e) {
      workflows = [];
    }

    function currentWorkflow() {
      const id = select.value;
      return workflows.find(function (w) {
        return w.id === id;
      }) || workflows[0] || null;
    }

    function renderDag(wf, trace) {
      svg.replaceChildren();
      svg.setAttribute("role", "img");
      if (!wf) {
        svg.setAttribute("aria-label", "Workflow DAG Canvas");
        return;
      }
      svg.setAttribute("aria-label", wf.name + " workflow diagram (" + wf.nodes.length + " nodes)");

      const defs = svgEl("defs");
      const markerDefault = svgEl("marker", {
        id: "arrow-default",
        viewBox: "0 0 10 10",
        refX: "9",
        refY: "5",
        markerWidth: "6",
        markerHeight: "6",
        orient: "auto-start-reverse"
      });
      markerDefault.appendChild(svgEl("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: "#94a3b8" }));

      const markerActive = svgEl("marker", {
        id: "arrow-active",
        viewBox: "0 0 10 10",
        refX: "9",
        refY: "5",
        markerWidth: "7",
        markerHeight: "7",
        orient: "auto-start-reverse"
      });
      markerActive.appendChild(svgEl("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: "#16a34a" }));

      defs.appendChild(markerDefault);
      defs.appendChild(markerActive);
      svg.appendChild(defs);

      const nodeMap = {};
      let maxX = 900;
      let maxY = 320;
      wf.nodes.forEach(function (n) {
        nodeMap[n.id] = n;
        if (n.x + NODE_W + 40 > maxX) {
          maxX = n.x + NODE_W + 40;
        }
        if (n.y + NODE_H + 40 > maxY) {
          maxY = n.y + NODE_H + 40;
        }
      });

      const visitedOrder = {};
      const takenEdges = {};
      if (trace && Array.isArray(trace.visited_nodes)) {
        trace.visited_nodes.forEach(function (nid, idx) {
          visitedOrder[nid] = idx + 1;
        });
      }
      if (trace && Array.isArray(trace.edges_taken)) {
        trace.edges_taken.forEach(function (eid) {
          takenEdges[eid] = true;
        });
      }

      function inspectNode(node) {
        if (!inspector || !wf) {
          return;
        }
        const allNodes = Array.from(svg.querySelectorAll(".wf-node"));
        allNodes.forEach(function (el) {
          el.classList.toggle("wf-node-selected", el.getAttribute("data-node-id") === node.id);
        });
        inspector.replaceChildren();
        inspector.classList.remove("muted");

        const titleEl = document.createElement("strong");
        titleEl.textContent = node.label + " (" + nodeKindType(node) + ")";
        inspector.appendChild(titleEl);

        const detailEl = document.createElement("div");
        detailEl.className = "mono muted";
        detailEl.textContent = "ID: " + node.id + (nodeSubtitle(node) ? " · " + nodeSubtitle(node) : "");
        inspector.appendChild(detailEl);

        const outgoing = wf.edges.filter(function (edge) {
          return edge.from === node.id;
        });
        if (outgoing.length > 0) {
          const listEl = document.createElement("ul");
          listEl.className = "wf-trace-list";
          outgoing.forEach(function (edge) {
            const li = document.createElement("li");
            const targetNode = nodeMap[edge.to];
            const targetLabel = targetNode ? targetNode.label : edge.to;
            li.textContent = "→ " + targetLabel + (edge.label ? " [" + edge.label + "]" : "");
            listEl.appendChild(li);
          });
          inspector.appendChild(listEl);
        }
      }

      // Draw edges first, collect labels for crisp top-layer rendering
      const edgesLayer = svgEl("g", { class: "wf-edges-layer" });
      const labelsLayer = svgEl("g", { class: "wf-labels-layer" });
      const placedLabels = [];
      const outgoingGroups = {};
      wf.edges.forEach(function (e) {
        if (!outgoingGroups[e.from]) {
          outgoingGroups[e.from] = [];
        }
        outgoingGroups[e.from].push(e);
      });

      function boxesOverlap(a, b) {
        return a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
      }

      function labelCollides(cx, cy, w, h) {
        const cand = { x: cx - w / 2, y: cy - 10, w: w, h: h };
        for (let i = 0; i < wf.nodes.length; i += 1) {
          const n = wf.nodes[i];
          if (boxesOverlap(cand, { x: n.x - 6, y: n.y - 6, w: NODE_W + 12, h: NODE_H + 12 })) {
            return true;
          }
        }
        for (let j = 0; j < placedLabels.length; j += 1) {
          if (boxesOverlap(cand, placedLabels[j])) {
            return true;
          }
        }
        return false;
      }

      wf.edges.forEach(function (e) {
        const src = nodeMap[e.from];
        const dst = nodeMap[e.to];
        if (!src || !dst) {
          return;
        }
        const x1 = src.x + NODE_W;
        const y1 = src.y + NODE_H / 2;
        const x2 = dst.x;
        const y2 = dst.y + NODE_H / 2;
        let d;
        let anchorX;
        let anchorY;

        // Route long horizontal edges cleanly below obstructing intermediate nodes.
        const bandTop = Math.min(y1, y2) - NODE_H / 2 - 8;
        const bandBottom = Math.max(y1, y2) + NODE_H / 2 + 8;
        let maxObsBottom = null;
        if (x2 - x1 > 160) {
          wf.nodes.forEach(function (obs) {
            if (obs.id === src.id || obs.id === dst.id) {
              return;
            }
            if (
              obs.x + NODE_W > x1 + 8 &&
              obs.x < x2 - 8 &&
              obs.y + NODE_H >= bandTop &&
              obs.y <= bandBottom
            ) {
              const bottom = obs.y + NODE_H;
              if (maxObsBottom === null || bottom > maxObsBottom) {
                maxObsBottom = bottom;
              }
            }
          });
        }

        if (maxObsBottom !== null) {
          const ctrlY = maxObsBottom + 44;
          const cx1 = x1 + 80;
          const cx2 = x2 - 80;
          d = "M " + x1 + " " + y1 + " C " + cx1 + " " + ctrlY + ", " + cx2 + " " + ctrlY + ", " + x2 + " " + y2;
          anchorX = 0.125 * x1 + 0.375 * cx1 + 0.375 * cx2 + 0.125 * x2;
          anchorY = 0.125 * y1 + 0.75 * ctrlY + 0.125 * y2;
          if (ctrlY + 24 > maxY) {
            maxY = ctrlY + 24;
          }
        } else {
          const mx = (x1 + x2) / 2;
          d = "M " + x1 + " " + y1 + " C " + mx + " " + y1 + ", " + mx + " " + y2 + ", " + x2 + " " + y2;
          anchorX = mx;
          if (x2 > x1 + 60) {
            anchorX = Math.max(x1 + 36, Math.min(x2 - 36, anchorX));
          }
          anchorY = (y1 + y2) / 2;
        }

        const active = Boolean(takenEdges[e.id]);
        const path = svgEl("path", {
          d: d,
          class: active ? "wf-edge wf-edge-active" : "wf-edge",
          "marker-end": active ? "url(#arrow-active)" : "url(#arrow-default)"
        });
        edgesLayer.appendChild(path);

        if (e.label) {
          const siblings = outgoingGroups[e.from] || [e];
          const sibIdx = siblings.indexOf(e);
          const fanOffset =
            maxObsBottom !== null
              ? 0
              : siblings.length > 1
                ? (sibIdx - (siblings.length - 1) / 2) * 18
                : -10;
          let lx = anchorX;
          let ly = anchorY + fanOffset;
          const labelW = Math.max(36, e.label.length * 6.4 + 12);
          const labelH = 15;

          if (labelCollides(lx, ly, labelW, labelH)) {
            const offsets = [
              [0, 18], [0, -18], [0, 36], [0, -36],
              [-18, -18], [18, -18], [-18, 18], [18, 18],
              [34, 0], [-34, 0], [34, 20], [-34, 20],
              [0, 54], [0, -54]
            ];
            for (let k = 0; k < offsets.length; k += 1) {
              const tx = lx + offsets[k][0];
              const ty = ly + offsets[k][1];
              if (tx - labelW / 2 >= 8 && ty - 10 >= 8 && !labelCollides(tx, ty, labelW, labelH)) {
                lx = tx;
                ly = ty;
                break;
              }
            }
          }

          placedLabels.push({ x: lx - labelW / 2, y: ly - 10, w: labelW, h: labelH });
          if (ly + 20 > maxY) {
            maxY = ly + 20;
          }
          if (lx + labelW / 2 + 16 > maxX) {
            maxX = lx + labelW / 2 + 16;
          }

          const bg = svgEl("rect", {
            x: lx - labelW / 2,
            y: ly - 10,
            width: labelW,
            height: labelH,
            rx: 4,
            ry: 4,
            class: "wf-edge-label-bg"
          });
          labelsLayer.appendChild(bg);

          const lbl = svgEl("text", {
            x: lx,
            y: ly + 1,
            class: active ? "wf-edge-label wf-edge-label-active" : "wf-edge-label",
            "text-anchor": "middle"
          });
          lbl.textContent = e.label;
          labelsLayer.appendChild(lbl);
        }
      });
      svg.setAttribute("viewBox", "0 0 " + maxX + " " + maxY);
      svg.appendChild(edgesLayer);

      // Draw nodes
      const nodesLayer = svgEl("g", { class: "wf-nodes-layer" });
      wf.nodes.forEach(function (n) {
        const kind = nodeKindType(n).toLowerCase();
        const stepNum = visitedOrder[n.id];
        const subRaw = nodeSubtitle(n);
        const g = svgEl("g", {
          class: "wf-node wf-node-" + kind + (stepNum ? " wf-node-active" : ""),
          transform: "translate(" + n.x + "," + n.y + ")",
          "data-node-id": n.id,
          tabindex: "0",
          role: "button",
          "aria-label": n.label + (subRaw ? " — " + subRaw : "")
        });
        g.addEventListener("click", function () {
          inspectNode(n);
        });
        g.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            inspectNode(n);
          }
        });

        const nodeTooltip = svgEl("title");
        nodeTooltip.textContent = subRaw ? n.label + " \u2014 " + subRaw : n.label;
        g.appendChild(nodeTooltip);

        const rect = svgEl("rect", {
          width: NODE_W,
          height: NODE_H,
          rx: 8,
          ry: 8,
          class: "wf-node-box"
        });
        g.appendChild(rect);

        const title = svgEl("text", {
          x: 10,
          y: 22,
          class: "wf-node-title"
        });
        const titleText = n.label.length > 20 ? n.label.slice(0, 19) + "…" : n.label;
        title.textContent = titleText;
        g.appendChild(title);

        const sub = svgEl("text", {
          x: 10,
          y: 40,
          class: "wf-node-sub"
        });
        sub.textContent = subRaw.length > 23 ? subRaw.slice(0, 22) + "…" : subRaw;
        g.appendChild(sub);

        if (stepNum) {
          const badge = svgEl("circle", {
            cx: NODE_W - 6,
            cy: 6,
            r: 12,
            class: "wf-step-badge"
          });
          g.appendChild(badge);
          const badgeTxt = svgEl("text", {
            x: NODE_W - 6,
            y: 10,
            "text-anchor": "middle",
            class: "wf-step-badge-text"
          });
          badgeTxt.textContent = "#" + stepNum;
          g.appendChild(badgeTxt);
        }

        nodesLayer.appendChild(g);
      });
      svg.appendChild(nodesLayer);
      svg.appendChild(labelsLayer);
    }

    function renderTraceSummary(trace) {
      if (!simStatus || !traceList) {
        return;
      }
      traceList.replaceChildren();
      simStatus.textContent = "Final outcome: " + trace.final_outcome + " (" + trace.visited_nodes.length + " nodes visited)";

      if (Array.isArray(trace.evaluated_conditions)) {
        trace.evaluated_conditions.forEach(function (c) {
          const li = document.createElement("li");
          li.textContent = "Condition [" + c.expr + "] => " + String(c.result);
          traceList.appendChild(li);
        });
      }
      if (Array.isArray(trace.quorum_tallies)) {
        trace.quorum_tallies.forEach(function (q) {
          const li = document.createElement("li");
          li.textContent = "Approval " + q.node_id + ": " + q.approvals + "/" + q.quorum_required + " (" + q.outcome + ")";
          traceList.appendChild(li);
        });
      }
      if (Array.isArray(trace.hitl_gates_hit)) {
        trace.hitl_gates_hit.forEach(function (h) {
          const li = document.createElement("li");
          li.textContent = "HITL Gate enforced: " + h;
          traceList.appendChild(li);
        });
      }
    }

    let simInFlight = false;
    async function runSimulation() {
      if (simInFlight) {
        return;
      }
      const wf = currentWorkflow();
      if (!wf) {
        return;
      }
      let ctxObj = {};
      try {
        ctxObj = JSON.parse(ctxInput.value || "{}");
      } catch (_e) {
        if (simStatus) {
          simStatus.textContent = "Invalid JSON in simulation context.";
        }
        return;
      }

      simInFlight = true;
      if (simBtn) {
        simBtn.disabled = true;
        simBtn.setAttribute("aria-busy", "true");
      }
      if (simStatus) {
        simStatus.textContent = "Running dry-run simulation...";
      }

      try {
        const resp = await fetch("/api/v1/workflows/" + encodeURIComponent(wf.id) + "/simulate", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ context: ctxObj, simulated_decisions: {} })
        });
        if (!resp.ok) {
          if (simStatus) {
            simStatus.textContent = "Simulation failed (HTTP " + resp.status + ")";
          }
          return;
        }
        const trace = await resp.json();
        renderDag(wf, trace);
        renderTraceSummary(trace);
      } catch (_err) {
        if (simStatus) {
          simStatus.textContent = "Simulation request failed.";
        }
      } finally {
        simInFlight = false;
        if (simBtn) {
          simBtn.disabled = false;
          simBtn.removeAttribute("aria-busy");
        }
      }
    }

    select.addEventListener("change", function () {
      renderDag(currentWorkflow(), null);
      if (simStatus) {
        simStatus.textContent = "Template selected. Click Run Dry-Run Simulation.";
      }
      if (traceList) {
        traceList.replaceChildren();
      }
    });

    if (simBtn) {
      simBtn.addEventListener("click", runSimulation);
    }

    // v0.5: Sovereign AI Workflow DAG Generator
    const aiPromptInput = document.getElementById("wf-ai-prompt");
    const aiGenBtn = document.getElementById("wf-ai-generate-btn");
    const aiStatus = document.getElementById("wf-ai-status");

    let aiInFlight = false;
    async function generateWithAi() {
      if (aiInFlight) {
        return;
      }
      const prompt = (aiPromptInput && aiPromptInput.value ? aiPromptInput.value : "").trim();
      if (!prompt) {
        if (aiStatus) {
          aiStatus.textContent = "Enter a workflow description first.";
        }
        return;
      }
      aiInFlight = true;
      if (aiGenBtn) {
        aiGenBtn.disabled = true;
        aiGenBtn.setAttribute("aria-busy", "true");
      }
      if (aiStatus) {
        aiStatus.textContent = "Generating & validating DAG via Sovereign AI...";
      }
      try {
        const resp = await fetch("/api/v1/ai/workflows/generate", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ prompt: prompt })
        });
        const data = await resp.json();
        if (!resp.ok || !data.workflow) {
          if (aiStatus) {
            aiStatus.textContent = "AI generation failed: " + (data.error || ("HTTP " + resp.status));
          }
          return;
        }
        const wf = data.workflow;
        workflows.unshift(wf);
        const opt = document.createElement("option");
        opt.value = wf.id;
        opt.textContent = wf.name + " (" + wf.target_kind + " · " + wf.nodes.length + " nodes)";
        select.prepend(opt);
        select.value = wf.id;
        renderDag(wf, null);
        if (aiStatus) {
          aiStatus.textContent =
            "Validated DAG loaded (" + wf.nodes.length + " nodes, topological order: " +
            (Array.isArray(data.topological_order) ? data.topological_order.join(" -> ") : "ok") + ").";
        }
      } catch (_err) {
        if (aiStatus) {
          aiStatus.textContent = "AI workflow generation request failed.";
        }
      } finally {
        aiInFlight = false;
        if (aiGenBtn) {
          aiGenBtn.disabled = false;
          aiGenBtn.removeAttribute("aria-busy");
        }
      }
    }

    if (aiGenBtn) {
      aiGenBtn.addEventListener("click", generateWithAi);
    }
    if (aiPromptInput) {
      aiPromptInput.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") {
          ev.preventDefault();
          generateWithAi();
        }
      });
    }

    renderDag(currentWorkflow(), null);
  }

  document.addEventListener("DOMContentLoaded", initDesigner);
})();
