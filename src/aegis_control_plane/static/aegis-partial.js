/* Zero-CDN Partial Swap, Polling, CSRF-Authenticated Mutations & DOMParser Hydration */
(function () {
  "use strict";

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="aegis-csrf"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function showToast(message, isError) {
    const box = document.getElementById("cpToast");
    if (!box) return;
    box.textContent = message;
    box.className = isError ? "toast-banner badge-danger" : "toast-banner badge-ok";
  }

  function swapHtmlSafely(targetEl, htmlText) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(htmlText, "text/html");
    const nodes = Array.from(doc.body.childNodes);
    targetEl.replaceChildren(...nodes);
  }

  let activeKpiAbort = null;

  async function fetchPartial(url, targetSelector, isKpi) {
    const target = document.querySelector(targetSelector);
    if (!target) return;
    let signal = undefined;
    if (isKpi && typeof AbortController !== "undefined") {
      if (activeKpiAbort) {
        activeKpiAbort.abort();
      }
      activeKpiAbort = new AbortController();
      signal = activeKpiAbort.signal;
    }
    try {
      const resp = await fetch(url, { credentials: "same-origin", signal: signal });
      if (!resp.ok) return;
      const html = await resp.text();
      swapHtmlSafely(target, html);
    } catch (err) {
      if (err && err.name === "AbortError") {
        return;
      }
      throw err;
    }
  }

  async function postJsonAction(url, bodyObj) {
    const resp = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-Aegis-CSRF-Token": getCsrfToken(),
      },
      body: JSON.stringify(bodyObj),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || "Action failed with status " + resp.status);
    }
    return data;
  }

  function resolveWindowHours() {
    const kpiWrap = document.getElementById("kpiCardsContainer");
    const params = new URLSearchParams(window.location.search);
    const fromQuery = params.get("window_hours");
    if (fromQuery !== null && fromQuery !== "") {
      if (kpiWrap) {
        kpiWrap.setAttribute("data-window-hours", fromQuery);
      }
      return fromQuery;
    }
    return kpiWrap ? kpiWrap.getAttribute("data-window-hours") : null;
  }

  function kpiPartialUrl() {
    const wh = resolveWindowHours();
    const kpiWrap = document.getElementById("kpiCardsContainer");
    const params = new URLSearchParams(window.location.search);
    const showStandby =
      params.get("show_standby") ||
      (kpiWrap ? kpiWrap.getAttribute("data-show-standby") : null);
    if (wh !== null && wh !== "") {
      let url = "/ui/partials/kpi-cards?window_hours=" + encodeURIComponent(wh);
      if (showStandby === "true") {
        url += "&show_standby=true";
      }
      return url;
    }
    const pollUrl = kpiWrap ? kpiWrap.getAttribute("data-poll-url") : null;
    return pollUrl || "/ui/partials/kpi-cards";
  }

  document.addEventListener("click", async function (event) {
    const btn = event.target.closest("[data-action]");
    if (!btn) return;
    const action = btn.getAttribute("data-action");

    try {
      if (action === "sync-nodes") {
        const res = await postJsonAction("/api/v1/sync", {});
        showToast("Synced nodes: +" + (res.new_events || 0) + " events, +" + (res.new_alerts || 0) + " alerts.", false);
        await fetchPartial(kpiPartialUrl(), "#kpiCardsContainer", true);
      } else if (action === "load-waterfall") {
        const traceId = btn.getAttribute("data-trace-id");
        if (traceId) {
          await fetchPartial("/ui/partials/waterfall/" + encodeURIComponent(traceId), "#waterfallContainer", false);
        }
      } else if (action === "hitl-decide") {
        const qid = btn.getAttribute("data-item-id");
        const nodeId = btn.getAttribute("data-node-id");
        const decision = btn.getAttribute("data-decision");
        await postJsonAction("/api/v1/hitl/rag/" + encodeURIComponent(qid) + "/decision", {
          node_id: nodeId,
          decision: decision,
          note: "Operator Console decision",
        });
        showToast("Submitted " + decision + " for " + qid + ".", false);
      }
    } catch (err) {
      showToast(err.message || "Request error", true);
    }
  });

  document.addEventListener("submit", async function (event) {
    const form = event.target.closest("form[data-ajax-action]");
    if (!form) return;
    event.preventDefault();
    const kind = form.getAttribute("data-ajax-action");

    try {
      if (kind === "suspend-tenant") {
        const fd = new FormData(form);
        const res = await postJsonAction("/api/v1/kill-switch/tenant/suspend", {
          node_id: String(fd.get("node_id") || ""),
          tenant_id: String(fd.get("tenant_id") || ""),
          reason: String(fd.get("reason") || ""),
          confirmation: String(fd.get("confirmation") || ""),
          crypto_shred: fd.get("crypto_shred") === "on",
        });
        showToast("Tenant suspend dispatched via " + res.node_id + ".", false);
      } else if (kind === "update-policy") {
        const fd = new FormData(form);
        const policyName = String(fd.get("policy_name") || "");
        const keyName = String(fd.get("key_name") || "");
        const numVal = Number(fd.get("value"));
        const payload = { updates: {} };
        payload.updates[keyName] = numVal;
        const res = await postJsonAction("/api/v1/policies/" + encodeURIComponent(policyName), payload);
        showToast("Policy " + policyName + " updated: " + res.reload_status + " (" + (res.detail || "") + ")", false);
      }
    } catch (err) {
      showToast(err.message || "Mutation rejected", true);
    }
  });

  setInterval(function () {
    const kpiWrap = document.getElementById("kpiCardsContainer");
    if (kpiWrap) {
      fetchPartial(kpiPartialUrl(), "#kpiCardsContainer", true);
    }
  }, 5000);
})();
