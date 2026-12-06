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
      svg.setAttribute("viewBox", "0 0 " + maxX + " " + maxY);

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

      // Draw edges first
      const edgesLayer = svgEl("g", { class: "wf-edges-layer" });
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
        const mx = (x1 + x2) / 2;
        const d = "M " + x1 + " " + y1 + " C " + mx + " " + y1 + ", " + mx + " " + y2 + ", " + x2 + " " + y2;
        const active = Boolean(takenEdges[e.id]);
        const path = svgEl("path", {
          d: d,
          class: active ? "wf-edge wf-edge-active" : "wf-edge",
          "marker-end": active ? "url(#arrow-active)" : "url(#arrow-default)"
        });
        edgesLayer.appendChild(path);

        if (e.label) {
          const lx = (x1 + x2) / 2;
          const ly = (y1 + y2) / 2 - 6;
          const lbl = svgEl("text", {
            x: lx,
            y: ly,
            class: active ? "wf-edge-label wf-edge-label-active" : "wf-edge-label",
            "text-anchor": "middle"
          });
          lbl.textContent = e.label;
          edgesLayer.appendChild(lbl);
        }
      });
      svg.appendChild(edgesLayer);

      // Draw nodes
      const nodesLayer = svgEl("g", { class: "wf-nodes-layer" });
      wf.nodes.forEach(function (n) {
        const kind = nodeKindType(n).toLowerCase();
        const stepNum = visitedOrder[n.id];
        const subRaw = nodeSubtitle(n);
        const g = svgEl("g", {
          class: "wf-node wf-node-" + kind + (stepNum ? " wf-node-active" : ""),
          transform: "translate(" + n.x + "," + n.y + ")"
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
