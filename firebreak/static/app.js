/* Firebreak live remediation board. Vanilla JS, no dependencies.
 * Every piece of server or user text reaches the DOM through textContent or
 * attribute setters, never innerHTML, so job content cannot inject markup. */
(function () {
  "use strict";

  var SEVERITIES = ["low", "medium", "high", "critical"];
  var STATUSES = ["queued", "running", "done", "failed"];
  var MAX_TITLE = 200;
  var MAX_DESCRIPTION = 8000;
  var POLL_ACTIVE_MS = 1500;
  var POLL_IDLE_MS = 8000;
  var POLL_MAX_BACKOFF_MS = 30000;
  var REQUEST_TIMEOUT_MS = 15000;

  // Benign maintenance findings for the one-click demo. Always local.
  var EXAMPLES = [
    {
      title: "Billing worker image pinned to end-of-life Python 3.8",
      severity: "medium",
      description:
        "The Dockerfile for the billing-worker service pins python:3.8-slim. Python 3.8 reached end of life in October 2024, so the base image no longer receives security updates.\n\n" +
        "The worker only consumes jobs from an internal queue and has no inbound network listener. Test suite covers invoice generation and retry logic.\n\n" +
        "Constraint: the service uses a C extension for PDF rendering that must be rebuilt against the new interpreter."
    },
    {
      title: "Session cookie set without an explicit SameSite attribute",
      severity: "low",
      description:
        "The account settings web app sets its session cookie with Secure and HttpOnly but no SameSite attribute. Current browsers default to Lax, but older embedded webviews used by the support kiosk do not.\n\n" +
        "All state-changing routes already require a CSRF form field. The app runs behind the shared reverse proxy, and cookie flags are set in the framework session config."
    },
    {
      title: "Staging debug logs include full request headers",
      severity: "high",
      description:
        "The staging API runs with log level DEBUG, and the request logger writes every incoming header to the shared log index. That includes Authorization headers from staging test clients.\n\n" +
        "The log index is readable by everyone in the engineering group. Production uses INFO and is not affected. Staging credentials are separate from production.\n\n" +
        "Need: stop the leak, clean up what is already indexed, and prevent the same regression."
    }
  ];

  // Shapes that commonly indicate credentials. A hint, not a scanner.
  var SECRET_PATTERNS = [
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
    /\bAKIA[0-9A-Z]{16}\b/,
    /\bgh[pousr]_[A-Za-z0-9]{30,}\b/,
    /\bgithub_pat_[A-Za-z0-9_]{30,}\b/,
    /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
    /\bsk-[A-Za-z0-9_-]{20,}/,
    /\bfw_[A-Za-z0-9]{16,}/,
    /\bAIza[0-9A-Za-z_-]{35}\b/,
    /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
    /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']?[^\s"']{6,}/i,
    /\bBearer\s+[A-Za-z0-9._~+\/-]{20,}=*/
  ];

  var state = {
    jobs: [],
    liveAvailable: false,
    loaded: false,
    filter: "all",
    selectedId: null,
    lastSync: 0,
    failures: 0,
    statusById: new Map(),
    fresh: new Set(),
    listSig: "",
    detailSig: "",
    pollTimer: 0,
    polling: false,
    mutationSeq: 0,
    submitting: false
  };

  var $ = function (id) { return document.getElementById(id); };
  var el = {};

  // ---------------------------------------------------------------- helpers

  function h(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === "text") node.textContent = String(value);
        else if (key === "className") node.className = value;
        else if (key === "dataset") Object.keys(value).forEach(function (d) { node.dataset[d] = String(value[d]); });
        else if (key.slice(0, 2) === "on" && typeof value === "function") node.addEventListener(key.slice(2), value);
        else node.setAttribute(key, value === true ? "" : String(value));
      });
    }
    append(node, children);
    return node;
  }

  function append(node, children) {
    if (children === null || children === undefined || children === false) return node;
    if (Array.isArray(children)) {
      children.forEach(function (c) { append(node, c); });
    } else if (children instanceof Node) {
      node.appendChild(children);
    } else {
      node.appendChild(document.createTextNode(String(children)));
    }
    return node;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function oneOf(value, allowed, fallback) {
    return allowed.indexOf(value) >= 0 ? value : fallback;
  }

  function str(value) { return typeof value === "string" ? value : value == null ? "" : String(value); }

  function num(value) {
    var n = Number(value);
    return Number.isFinite(n) && n >= 0 ? n : 0;
  }

  function normalizeJob(raw) {
    if (!raw || typeof raw !== "object") return null;
    var id = str(raw.id);
    if (!id) return null;
    return {
      id: id,
      title: str(raw.title) || "Untitled finding",
      description: str(raw.description),
      severity: oneOf(raw.severity, SEVERITIES, "unknown"),
      live: raw.live === true,
      status: oneOf(raw.status, STATUSES, "queued"),
      created_at: str(raw.created_at),
      updated_at: str(raw.updated_at),
      report: str(raw.report),
      error: str(raw.error),
      model: str(raw.model),
      tokens: num(raw.tokens),
      elapsed_ms: num(raw.elapsed_ms)
    };
  }

  function parseTime(iso) {
    var t = Date.parse(iso);
    return Number.isFinite(t) ? t : 0;
  }

  var rtf = typeof Intl !== "undefined" && Intl.RelativeTimeFormat
    ? new Intl.RelativeTimeFormat(undefined, { numeric: "auto", style: "short" })
    : null;

  function relative(ms) {
    if (!ms) return "unknown time";
    var diff = Math.round((ms - Date.now()) / 1000);
    var abs = Math.abs(diff);
    if (abs < 5) return "just now";
    if (!rtf) return new Date(ms).toLocaleString();
    if (abs < 60) return rtf.format(diff, "second");
    if (abs < 3600) return rtf.format(Math.round(diff / 60), "minute");
    if (abs < 86400) return rtf.format(Math.round(diff / 3600), "hour");
    return rtf.format(Math.round(diff / 86400), "day");
  }

  function absolute(ms) {
    if (!ms) return "Unknown";
    return new Date(ms).toLocaleString(undefined, {
      year: "numeric", month: "short", day: "numeric",
      hour: "2-digit", minute: "2-digit", second: "2-digit"
    });
  }

  function duration(ms) {
    if (ms < 1000) return Math.round(ms) + " ms";
    var s = ms / 1000;
    if (s < 60) return s.toFixed(s < 10 ? 1 : 0) + " s";
    var m = Math.floor(s / 60);
    var rest = Math.round(s - m * 60);
    if (m < 60) return m + " min " + rest + " s";
    var hr = Math.floor(m / 60);
    return hr + " h " + (m - hr * 60) + " min";
  }

  function clock(ms) {
    var total = Math.max(0, Math.floor(ms / 1000));
    var m = Math.floor(total / 60);
    var s = total % 60;
    return m + ":" + (s < 10 ? "0" : "") + s;
  }

  function slug(text) {
    var s = str(text).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
    return s || "finding";
  }

  var STATUS_LABEL = { queued: "Queued", running: "Running", done: "Done", failed: "Failed" };
  var SEV_LABEL = { low: "Low", medium: "Medium", high: "High", critical: "Critical", unknown: "Unrated" };

  function isActive(job) { return job.status === "queued" || job.status === "running"; }

  function announce(message) {
    // Clear then set so repeated identical messages are still spoken.
    el.announcer.textContent = "";
    window.setTimeout(function () { el.announcer.textContent = message; }, 60);
  }

  // ---------------------------------------------------------------- API

  function api(path, options) {
    options = options || {};
    var controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    var timer = controller ? window.setTimeout(function () { controller.abort(); }, REQUEST_TIMEOUT_MS) : 0;
    var init = {
      method: options.method || "GET",
      headers: { Accept: "application/json" },
      credentials: "same-origin",
      cache: "no-store"
    };
    if (controller) init.signal = controller.signal;
    if (options.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(options.body);
    }
    return fetch(path, init).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        if (text) {
          try { data = JSON.parse(text); } catch (e) { data = null; }
        }
        if (!res.ok) {
          var msg = data && typeof data.error === "string" && data.error
            ? data.error
            : "Request failed (HTTP " + res.status + ").";
          var err = new Error(msg);
          err.status = res.status;
          throw err;
        }
        if (data === null) throw new Error("The server sent a response that is not JSON.");
        return data;
      });
    }, function (err) {
      if (err && err.name === "AbortError") throw new Error("The server took too long to respond.");
      throw new Error("Could not reach the Firebreak server.");
    }).finally(function () {
      if (timer) window.clearTimeout(timer);
    });
  }

  function createJob(payload) {
    return api("/api/jobs", { method: "POST", body: payload }).then(function (data) {
      var job = normalizeJob(data);
      if (!job) throw new Error("The server did not return a job.");
      state.mutationSeq += 1;
      upsert(job);
      return job;
    });
  }

  function upsert(job) {
    var i = state.jobs.findIndex(function (j) { return j.id === job.id; });
    if (i >= 0) state.jobs[i] = job; else state.jobs.push(job);
    state.statusById.set(job.id, job.status);
  }

  // ---------------------------------------------------------------- polling

  function schedule(delay) {
    window.clearTimeout(state.pollTimer);
    if (document.hidden) {
      renderSync();
      return;
    }
    state.pollTimer = window.setTimeout(poll, delay);
  }

  function nextDelay() {
    if (state.failures > 0) {
      return Math.min(POLL_MAX_BACKOFF_MS, 2000 * Math.pow(2, state.failures - 1));
    }
    return state.jobs.some(isActive) ? POLL_ACTIVE_MS : POLL_IDLE_MS;
  }

  function poll() {
    if (state.polling) return;
    state.polling = true;
    var seq = state.mutationSeq;
    api("/api/board").then(function (data) {
      state.failures = 0;
      state.lastSync = Date.now();
      // A job was created while this request was in flight; this snapshot
      // may predate it, so drop it rather than briefly losing the new job.
      if (seq !== state.mutationSeq && state.loaded) {
        state.liveAvailable = !!(data && data.live_available === true);
        renderLive();
        return;
      }
      applyBoard(data);
    }, function (err) {
      state.failures += 1;
      state.lastError = err.message;
      if (!state.loaded) renderLoadError(err.message);
    }).then(function () {
      state.polling = false;
      renderSync();
      schedule(nextDelay());
    });
  }

  function applyBoard(data) {
    var list = data && Array.isArray(data.jobs) ? data.jobs : [];
    var jobs = [];
    list.forEach(function (raw) {
      var job = normalizeJob(raw);
      if (job) jobs.push(job);
    });

    if (state.loaded) {
      jobs.forEach(function (job) {
        var prev = state.statusById.get(job.id);
        if (prev && prev !== job.status) {
          if (job.status === "done") { announce("Report ready: " + job.title); state.fresh.add(job.id); }
          else if (job.status === "failed") { announce("Failed: " + job.title); state.fresh.add(job.id); }
        }
      });
    }

    state.statusById = new Map(jobs.map(function (j) { return [j.id, j.status]; }));
    state.jobs = jobs;
    state.liveAvailable = !!(data && data.live_available === true);
    state.loaded = true;

    if (state.selectedId && !jobs.some(function (j) { return j.id === state.selectedId; })) {
      state.selectedId = null;
    }
    render();
  }

  // ---------------------------------------------------------------- render

  function sortedJobs() {
    return state.jobs.slice().sort(function (a, b) {
      return parseTime(b.created_at) - parseTime(a.created_at) || (a.id < b.id ? 1 : -1);
    });
  }

  function counts() {
    var c = { total: state.jobs.length, queued: 0, running: 0, done: 0, failed: 0 };
    state.jobs.forEach(function (j) { c[j.status] += 1; });
    c.active = c.queued + c.running;
    return c;
  }

  function matchesFilter(job) {
    switch (state.filter) {
      case "active": return isActive(job);
      case "done": return job.status === "done";
      case "failed": return job.status === "failed";
      default: return true;
    }
  }

  function render() {
    renderLive();
    renderCounts();
    renderList();
    renderDetail();
    renderSync();
    var c = counts();
    document.title = (c.active ? "(" + c.active + ") " : "") + "Firebreak · Remediation board";
  }

  function renderLive() {
    var pill = el.livePill;
    if (!state.loaded) return;
    if (state.liveAvailable) {
      pill.dataset.state = "available";
      el.livePillText.textContent = "Fireworks live · opt-in, billed";
      el.live.disabled = false;
      el.liveHelp.textContent = "Off by default. Opt in per finding; the run is billed.";
    } else {
      pill.dataset.state = "off";
      el.livePillText.textContent = "Fireworks live · not configured";
      el.live.checked = false;
      el.live.disabled = true;
      el.liveHelp.textContent = "Not configured on this server. Runs use the local engine.";
    }
    syncLiveUI();
  }

  function renderCounts() {
    var c = counts();
    ["total", "queued", "running", "done", "failed"].forEach(function (k) {
      el["count_" + k].textContent = String(c[k]);
    });
    var filterCounts = { all: c.total, active: c.active, done: c.done, failed: c.failed };
    document.querySelectorAll("[data-count]").forEach(function (node) {
      node.textContent = String(filterCounts[node.dataset.count] || 0);
    });
  }

  function renderLoadError(message) {
    el.boardLoading.hidden = false;
    clear(el.boardLoading);
    append(el.boardLoading, h("p", { className: "form-error", role: "alert" }, [
      message + " Retrying automatically."
    ]));
  }

  function renderList() {
    el.boardLoading.hidden = state.loaded;
    if (!state.loaded) return;

    var hasJobs = state.jobs.length > 0;
    el.boardEmpty.hidden = hasJobs;
    el.filters.hidden = !hasJobs;
    el.list.hidden = !hasJobs;

    var visible = sortedJobs().filter(matchesFilter);
    el.filterEmpty.hidden = !hasJobs || visible.length > 0;

    var sig = state.filter + "|" + state.selectedId + "|" + visible.map(function (j) {
      return j.id + ":" + j.status + ":" + j.updated_at + ":" + j.title + ":" + j.severity;
    }).join(",") + "|" + Array.from(state.fresh).join(",");
    if (sig === state.listSig) return;
    state.listSig = sig;

    var focusedId = document.activeElement && document.activeElement.dataset
      ? document.activeElement.dataset.jobId : null;

    clear(el.list);
    visible.forEach(function (job) { el.list.appendChild(jobItem(job)); });
    state.fresh.clear();

    if (focusedId) {
      var again = el.list.querySelector('[data-job-id="' + cssEscape(focusedId) + '"]');
      if (again) again.focus({ preventScroll: true });
    }
  }

  function cssEscape(value) {
    if (window.CSS && typeof window.CSS.escape === "function") return window.CSS.escape(value);
    return String(value).replace(/[^a-zA-Z0-9_-]/g, function (ch) { return "\\" + ch; });
  }

  function statusChip(job) {
    return h("span", { className: "chip chip-status", dataset: { status: job.status } }, STATUS_LABEL[job.status]);
  }

  function sevChip(job) {
    return h("span", { className: "chip chip-sev", dataset: { sev: job.severity } }, [
      h("span", { className: "visually-hidden", text: "Severity: " }),
      SEV_LABEL[job.severity]
    ]);
  }

  function engineChip(job) {
    return h("span", { className: "chip chip-engine", dataset: { live: job.live } }, job.live ? "Fireworks · billed" : "Local");
  }

  function track(job) {
    return h("span", { className: "track", dataset: { status: job.status }, "aria-hidden": "true" }, [
      h("i"), h("i"), h("i")
    ]);
  }

  function jobItem(job) {
    var selected = job.id === state.selectedId;
    var button = h("button", {
      type: "button",
      className: "job" + (state.fresh.has(job.id) ? " is-fresh" : ""),
      "aria-current": selected ? "true" : null,
      dataset: { jobId: job.id },
      onclick: function () { select(job.id, true); }
    }, [
      h("span", { className: "sev-bar", dataset: { sev: job.severity }, "aria-hidden": "true" }),
      h("span", { className: "job-title", text: job.title }),
      h("span", { className: "job-meta" }, [
        statusChip(job),
        sevChip(job),
        engineChip(job),
        h("time", { datetime: job.created_at, dataset: { rel: job.created_at } }, relative(parseTime(job.created_at)))
      ]),
      track(job)
    ]);
    return h("li", null, button);
  }

  function select(id, moveFocus) {
    state.selectedId = id;
    try {
      history.replaceState(null, "", id ? "#job=" + encodeURIComponent(id) : location.pathname + location.search);
    } catch (e) { /* ignore: history may be unavailable */ }
    render();
    if (moveFocus && id) {
      var title = $("detail-title");
      el.detail.scrollIntoView({ block: "start", behavior: prefersReducedMotion() ? "auto" : "smooth" });
      if (title) {
        title.setAttribute("tabindex", "-1");
        title.focus({ preventScroll: true });
      }
    }
  }

  function prefersReducedMotion() {
    return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function selectedJob() {
    if (!state.selectedId) return null;
    return state.jobs.find(function (j) { return j.id === state.selectedId; }) || null;
  }

  function renderDetail() {
    var job = selectedJob();
    var sig = job ? [job.id, job.status, job.updated_at, job.report.length, job.error, job.title].join("|") : "none:" + state.jobs.length + ":" + state.loaded;
    if (sig === state.detailSig) return;
    state.detailSig = sig;

    var hadFocus = el.detail.contains(document.activeElement) && document.activeElement !== el.detail;
    var focusRole = hadFocus && document.activeElement.dataset ? document.activeElement.dataset.role : null;

    clear(el.detailBody);
    el.detail.dataset.empty = job ? "false" : "true";

    if (!job) {
      append(el.detailBody, [
        h("p", { className: "eyebrow", text: "Detail" }),
        h("h2", { id: "detail-title", className: "panel-title", text: "No finding selected" }),
        h("p", { className: "muted", text: state.jobs.length
          ? "Pick a finding from the queue to follow its progress and read its report."
          : "Reports appear here once a finding is on the board." })
      ]);
      return;
    }

    var created = parseTime(job.created_at);
    var updated = parseTime(job.updated_at);

    var head = h("header", { className: "detail-head" }, [
      h("a", { className: "back-link", href: "#board", "data-role": "back" }, "\u2190 Back to queue"),
      h("p", { className: "eyebrow" }, ["Finding \u00b7 ", h("span", { text: job.id })]),
      h("h2", { id: "detail-title", className: "detail-title", text: job.title }),
      h("div", { className: "detail-chips" }, [statusChip(job), sevChip(job), engineChip(job)])
    ]);

    var facts = h("dl", { className: "facts" }, [
      fact("Submitted", h("time", { datetime: job.created_at }, absolute(created)),
        h("span", { className: "sub", dataset: { rel: job.created_at } }, relative(created))),
      fact("Last update", h("time", { datetime: job.updated_at, dataset: { rel: job.updated_at } }, relative(updated))),
      isActive(job) && created
        ? fact("Open for", h("span", { dataset: { since: job.created_at } }, clock(Date.now() - created)))
        : null,
      job.elapsed_ms > 0 ? fact("Engine time", duration(job.elapsed_ms)) : null,
      fact("Engine", job.live ? "Fireworks (billed)" : "Local"),
      job.model ? fact("Model", h("code", { text: job.model })) : null,
      job.tokens > 0 ? fact("Tokens", job.tokens.toLocaleString()) : null
    ]);

    var supplied = h("section", { className: "detail-section", "aria-labelledby": "supplied-title" }, [
      h("h3", { id: "supplied-title", className: "section-title", text: "Finding as supplied" }),
      job.description
        ? h("p", { className: "supplied", text: job.description })
        : h("p", { className: "muted", text: "No description was supplied." })
    ]);

    append(el.detailBody, [head, stages(job), facts, supplied, reportSection(job)]);

    if (focusRole) {
      var target = el.detailBody.querySelector('[data-role="' + focusRole + '"]');
      if (target) target.focus({ preventScroll: true });
    }
  }

  function fact(label, value, sub) {
    return h("div", { className: "fact" }, [h("dt", { text: label }), h("dd", null, [value, sub || null])]);
  }

  function stages(job) {
    var map = {
      queued: ["current", "pending", "pending"],
      running: ["complete", "current", "pending"],
      done: ["complete", "complete", "ok"],
      failed: ["complete", "complete", "failed"]
    }[job.status];
    var labels = ["Queued", "Drafting", job.status === "failed" ? "Failed" : "Report ready"];
    return h("ol", { className: "stages", "aria-label": "Progress" }, labels.map(function (label, i) {
      var st = map[i];
      var sr = st === "complete" || st === "ok" ? " (complete)" : st === "current" ? " (in progress)" : st === "failed" ? " (stopped)" : " (not started)";
      return h("li", { className: "stage", dataset: { state: st }, "aria-current": st === "current" ? "step" : null }, [
        label, h("span", { className: "visually-hidden", text: sr })
      ]);
    }));
  }

  function reportSection(job) {
    var section = h("section", { className: "detail-section", "aria-labelledby": "report-title" });

    if (job.status === "failed") {
      append(section, [
        h("h3", { id: "report-title", className: "section-title", text: "Remediation report" }),
        h("div", { className: "error-box" }, [
          h("strong", { text: "The job failed." }),
          job.error || "No error message was recorded."
        ])
      ]);
      if (job.report) append(section, h("div", { className: "report md" }, renderMarkdown(job.report)));
      return section;
    }

    if (job.status !== "done") {
      append(section, [
        h("h3", { id: "report-title", className: "section-title", text: "Remediation report" }),
        h("div", { className: "pending" }, [
          h("span", { className: "ember-line", "aria-hidden": "true" }),
          h("p", { text: job.status === "queued"
            ? "Waiting for a worker. This view updates on its own."
            : "Drafting the report. This view updates on its own." })
        ])
      ]);
      return section;
    }

    var copyStatus = h("p", { className: "copy-status", role: "status" });
    var actions = h("div", { className: "report-actions" }, [
      h("a", {
        className: "btn btn-dark btn-sm",
        href: "/api/jobs/" + encodeURIComponent(job.id) + "/report",
        download: "firebreak-" + slug(job.title) + ".md",
        "data-role": "download"
      }, "Download Markdown"),
      job.report ? h("button", {
        type: "button",
        className: "btn btn-secondary btn-sm",
        "data-role": "copy",
        onclick: function () { copyReport(job, copyStatus); }
      }, "Copy") : null
    ]);

    append(section, [
      h("div", { className: "report-head" }, [
        h("h3", { id: "report-title", className: "section-title", text: "Remediation report" }),
        actions
      ]),
      job.report
        ? h("div", { className: "report md" }, renderMarkdown(stripSuppliedSection(job.report)))
        : h("p", { className: "muted", text: "The job finished without report text." }),
      copyStatus
    ]);
    return section;
  }

  function copyReport(job, statusNode) {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      statusNode.textContent = "Copying is not available here. Use Download Markdown instead.";
      return;
    }
    navigator.clipboard.writeText(job.report).then(function () {
      statusNode.textContent = "Report copied as Markdown.";
    }, function () {
      statusNode.textContent = "Could not copy. Use Download Markdown instead.";
    });
  }

  function renderSync() {
    var node = el.sync;
    if (document.hidden && state.loaded) {
      node.dataset.state = "paused";
      node.textContent = "Paused while hidden";
    } else if (state.failures > 0) {
      node.dataset.state = "error";
      node.textContent = "Offline \u00b7 retrying";
      node.title = state.lastError || "";
    } else if (state.lastSync) {
      node.dataset.state = "ok";
      node.textContent = "Synced " + relative(state.lastSync);
      node.title = "";
    } else {
      node.dataset.state = "connecting";
      node.textContent = "Connecting\u2026";
    }
  }

  function tick() {
    var now = Date.now();
    document.querySelectorAll("[data-rel]").forEach(function (node) {
      node.textContent = relative(parseTime(node.dataset.rel));
    });
    document.querySelectorAll("[data-since]").forEach(function (node) {
      var t = parseTime(node.dataset.since);
      if (t) node.textContent = clock(now - t);
    });
    renderSync();
  }

  // ---------------------------------------------------------------- markdown
  // Small, safe subset renderer. Produces DOM nodes, never HTML strings.

  function stripSuppliedSection(src) {
    var lines = str(src).replace(/\r\n?/g, "\n").split("\n");
    for (var i = 0; i < lines.length; i++) {
      if (!/^## Finding as supplied\s*$/.test(lines[i])) continue;
      var j = i + 1;
      while (j < lines.length && isBlank(lines[j])) j++;
      var open = j < lines.length ? /^(`{3,})[^\n]*$/.exec(lines[j]) : null;
      if (!open) continue;
      var closeRe = new RegExp("^" + open[1] + "`*\\s*$");
      var k = j + 1;
      while (k < lines.length && !closeRe.test(lines[k])) k++;
      if (k >= lines.length) continue;
      var end = k + 1;
      while (end < lines.length && isBlank(lines[end])) end++;
      var start = i;
      while (start > 0 && isBlank(lines[start - 1])) start--;
      var kept = lines.slice(0, start);
      if (kept.length && end < lines.length) kept.push("");
      return kept.concat(lines.slice(end)).join("\n");
    }
    return src;
  }

  function renderMarkdown(src) {
    var frag = document.createDocumentFragment();
    var lines = str(src).replace(/\r\n?/g, "\n").split("\n");
    renderBlocks(lines, frag, 0);
    return frag;
  }

  var RE_FENCE = /^\s{0,3}(`{3,}|~{3,})\s*([\w+#.-]*)/;
  var RE_HEADING = /^\s{0,3}(#{1,6})\s+(.*?)(?:\s+#+)?\s*$/;
  var RE_HR = /^\s{0,3}([-*_])(?:\s*\1){2,}\s*$/;
  var RE_QUOTE = /^\s{0,3}>\s?/;
  var RE_LIST = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;
  var RE_TABLE_SEP = /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/;

  function indentOf(line) {
    var m = /^[ \t]*/.exec(line)[0];
    return m.replace(/\t/g, "    ").length;
  }

  function isBlank(line) { return !line || /^\s*$/.test(line); }

  function startsBlock(line, next) {
    return RE_FENCE.test(line) || RE_HEADING.test(line) || RE_HR.test(line) ||
      RE_QUOTE.test(line) || RE_LIST.test(line) ||
      (line.indexOf("|") >= 0 && next !== undefined && RE_TABLE_SEP.test(next));
  }

  function renderBlocks(lines, parent, depth) {
    var i = 0;
    while (i < lines.length) {
      var line = lines[i];
      if (isBlank(line)) { i++; continue; }

      var m = RE_FENCE.exec(line);
      if (m) {
        var fence = m[1];
        var code = [];
        i++;
        while (i < lines.length && !(new RegExp("^\\s{0,3}" + fence.charAt(0) + "{" + fence.length + ",}\\s*$").test(lines[i]))) {
          code.push(lines[i]);
          i++;
        }
        i++;
        var codeEl = h("code", { text: code.join("\n") });
        if (m[2]) codeEl.dataset.lang = m[2];
        parent.appendChild(h("pre", { tabindex: "0" }, codeEl));
        continue;
      }

      m = RE_HEADING.exec(line);
      if (m) {
        var level = Math.min(6, m[1].length + 3);
        parent.appendChild(append(h("h" + level), inline(m[2])));
        i++;
        continue;
      }

      if (RE_HR.test(line)) { parent.appendChild(h("hr")); i++; continue; }

      if (RE_QUOTE.test(line)) {
        var quoted = [];
        while (i < lines.length && !isBlank(lines[i]) && RE_QUOTE.test(lines[i])) {
          quoted.push(lines[i].replace(RE_QUOTE, ""));
          i++;
        }
        var bq = h("blockquote");
        if (depth < 6) renderBlocks(quoted, bq, depth + 1); else append(bq, quoted.join(" "));
        parent.appendChild(bq);
        continue;
      }

      if (RE_LIST.test(line)) {
        i = renderMdList(lines, i, parent, depth);
        continue;
      }

      if (line.indexOf("|") >= 0 && i + 1 < lines.length && RE_TABLE_SEP.test(lines[i + 1])) {
        i = renderTable(lines, i, parent);
        continue;
      }

      var para = [];
      while (i < lines.length && !isBlank(lines[i]) && (para.length === 0 || !startsBlock(lines[i], lines[i + 1]))) {
        para.push(lines[i].trim());
        i++;
      }
      parent.appendChild(append(h("p"), inline(para.join(" "))));
    }
  }

  function renderMdList(lines, i, parent, depth) {
    var first = RE_LIST.exec(lines[i]);
    var baseIndent = indentOf(first[1]);
    var ordered = /\d/.test(first[2]);
    var list = h(ordered ? "ol" : "ul");
    if (ordered) {
      var start = parseInt(first[2], 10);
      if (start !== 1 && Number.isFinite(start)) list.setAttribute("start", String(start));
    }

    while (i < lines.length) {
      var m = RE_LIST.exec(lines[i]);
      if (!m || indentOf(m[1]) !== baseIndent || /\d/.test(m[2]) !== ordered) break;
      var content = [m[3]];
      var contentIndent = baseIndent + m[2].length + 1;
      i++;
      while (i < lines.length) {
        var line = lines[i];
        if (isBlank(line)) {
          var k = i + 1;
          while (k < lines.length && isBlank(lines[k])) k++;
          if (k < lines.length && indentOf(lines[k]) > baseIndent) { content.push(""); i++; continue; }
          break;
        }
        if (indentOf(line) > baseIndent) {
          content.push(line.replace(new RegExp("^[ \\t]{0," + contentIndent + "}"), ""));
          i++;
          continue;
        }
        if (RE_LIST.test(line) || startsBlock(line, lines[i + 1])) break;
        content.push(line.trim()); // lazy continuation
        i++;
      }

      var li = h("li");
      var task = /^\[([ xX])\]\s+/.exec(content[0]);
      if (task) {
        var checked = task[1] !== " ";
        content[0] = content[0].slice(task[0].length);
        li.className = "task-item";
        li.appendChild(h("span", { className: "task", "aria-hidden": "true", text: checked ? "\u2611" : "\u2610" }));
        li.appendChild(h("span", { className: "visually-hidden", text: checked ? "Done: " : "To do: " }));
      }
      var inner = document.createDocumentFragment();
      if (depth < 6) renderBlocks(content, inner, depth + 1); else append(inner, inline(content.join(" ")));
      // Tight list items: unwrap a lone paragraph.
      if (inner.childNodes.length >= 1 && inner.firstChild.nodeName === "P" && content.indexOf("") < 0) {
        var p = inner.firstChild;
        inner.removeChild(p);
        while (p.firstChild) li.appendChild(p.firstChild);
      }
      li.appendChild(inner);
      list.appendChild(li);
    }
    parent.appendChild(list);
    return i;
  }

  function splitRow(line) {
    var s = line.trim();
    if (s.charAt(0) === "|") s = s.slice(1);
    if (s.charAt(s.length - 1) === "|" && s.charAt(s.length - 2) !== "\\") s = s.slice(0, -1);
    return s.split(/(?<!\\)\|/).map(function (c) { return c.trim().replace(/\\\|/g, "|"); });
  }

  function renderTable(lines, i, parent) {
    var header = splitRow(lines[i]);
    var aligns = splitRow(lines[i + 1]).map(function (c) {
      var left = c.charAt(0) === ":";
      var right = c.charAt(c.length - 1) === ":";
      return right && left ? "center" : right ? "right" : null;
    });
    i += 2;
    var thead = h("thead", null, h("tr", null, header.map(function (c) {
      return append(h("th", { scope: "col" }), inline(c));
    })));
    var tbody = h("tbody");
    while (i < lines.length && !isBlank(lines[i]) && lines[i].indexOf("|") >= 0) {
      var cells = splitRow(lines[i]);
      var tr = h("tr");
      for (var c = 0; c < header.length; c++) {
        var td = append(h("td"), inline(cells[c] || ""));
        if (aligns[c]) td.className = "align-" + aligns[c];
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
      i++;
    }
    parent.appendChild(h("div", { className: "table-wrap", tabindex: "0", role: "region", "aria-label": "Table" },
      h("table", null, [thead, tbody])));
    return i;
  }

  var RE_INLINE = new RegExp([
    "\\\\([\\\\`*_{}\\[\\]()#+!|~.-])",              // 1 escaped char
    "(`+)([\\s\\S]+?)\\2",                           // 2,3 code span
    "\\*\\*(?=\\S)([\\s\\S]*?\\S)\\*\\*",            // 4 strong
    "__(?=\\S)([\\s\\S]*?\\S)__",                    // 5 strong
    "\\*(?=[^\\s*])([^*]*?[^\\s*])\\*",              // 6 em
    "(?<![\\w])_(?=[^\\s_])([^_]*?[^\\s_])_(?![\\w])", // 7 em
    "\\[([^\\]\\n]+)\\]\\(\\s*([^()\\s]+)\\s*\\)",   // 8,9 link
    "(https?:\\/\\/[^\\s<>()\\[\\]\\\\]*[^\\s<>()\\[\\]\\\\.,;:!?'\"])" // 10 bare url
  ].join("|"), "g");

  function decodeEntities(text) {
    return text.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  }

  function safeHref(url) {
    try {
      var u = new URL(url, location.href);
      return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
    } catch (e) {
      return null;
    }
  }

  function inline(text, depth) {
    depth = depth || 0;
    var out = [];
    var last = 0;
    var m;
    var re = new RegExp(RE_INLINE.source, "g");
    while ((m = re.exec(text)) !== null) {
      if (m.index > last) out.push(decodeEntities(text.slice(last, m.index)));
      if (m[1] !== undefined) {
        out.push(m[1]);
      } else if (m[3] !== undefined) {
        var code = m[3];
        if (code.length >= 2 && code.charAt(0) === " " && code.charAt(code.length - 1) === " " && /\S/.test(code)) {
          code = code.slice(1, -1);
        }
        out.push(h("code", { text: code }));
      } else if (m[4] !== undefined || m[5] !== undefined) {
        var strong = h("strong");
        var strongInner = m[4] !== undefined ? m[4] : m[5];
        append(strong, depth < 4 ? inline(strongInner, depth + 1) : decodeEntities(strongInner));
        out.push(strong);
      } else if (m[6] !== undefined || m[7] !== undefined) {
        var em = h("em");
        var emInner = m[6] !== undefined ? m[6] : m[7];
        append(em, depth < 4 ? inline(emInner, depth + 1) : decodeEntities(emInner));
        out.push(em);
      } else if (m[8] !== undefined) {
        var href = safeHref(m[9]);
        if (href) {
          out.push(h("a", { href: href, rel: "noopener noreferrer nofollow", target: "_blank" }, decodeEntities(m[8])));
        } else {
          out.push(decodeEntities(m[8]) + " (" + m[9] + ")");
        }
      } else if (m[10] !== undefined) {
        var bare = safeHref(m[10]);
        out.push(bare ? h("a", { href: bare, rel: "noopener noreferrer nofollow", target: "_blank" }, m[10]) : m[10]);
      }
      last = re.lastIndex;
    }
    if (last < text.length) out.push(decodeEntities(text.slice(last)));
    return out;
  }

  // ---------------------------------------------------------------- form

  function syncLiveUI() {
    var live = el.live.checked && !el.live.disabled;
    el.liveWarning.hidden = !live;
    if (!live) {
      el.ack.checked = false;
      setFieldError(el.ack, el.ackErr, "");
    }
    if (!state.submitting) el.submit.textContent = live ? "Queue billed live run" : "Queue local run";
    el.submit.classList.toggle("is-live", live);
    checkSecrets();
  }

  function looksSecret(text) {
    return SECRET_PATTERNS.some(function (re) { return re.test(text); });
  }

  function checkSecrets() {
    var text = el.title.value + "\n" + el.description.value;
    var hit = looksSecret(text);
    var live = el.live.checked && !el.live.disabled;
    if (!hit) {
      el.secretHint.hidden = true;
      el.secretHint.textContent = "";
    } else {
      el.secretHint.hidden = false;
      el.secretHint.textContent = live
        ? "This text looks like it contains a credential. Remove it before a live run: live runs send the text to Fireworks."
        : "This text looks like it contains a credential. Describe the issue without pasting the secret itself.";
    }
    return hit;
  }

  function setFieldError(input, node, message) {
    if (message) {
      node.textContent = message;
      node.hidden = false;
      input.setAttribute("aria-invalid", "true");
    } else {
      node.textContent = "";
      node.hidden = true;
      input.removeAttribute("aria-invalid");
    }
  }

  function showFormError(message) {
    el.formError.textContent = message || "";
    el.formError.hidden = !message;
  }

  function onSubmit(event) {
    event.preventDefault();
    if (state.submitting) return;
    showFormError("");

    var title = el.title.value.trim();
    var description = el.description.value.trim();
    var severityInput = el.form.querySelector('input[name="severity"]:checked');
    var severity = severityInput ? severityInput.value : "medium";
    var live = el.live.checked && !el.live.disabled && state.liveAvailable;
    var firstInvalid = null;

    var titleErr = !title
      ? "Give the finding a short title."
      : title.length > MAX_TITLE
        ? "Title must be at most " + MAX_TITLE + " characters."
        : "";
    setFieldError(el.title, el.titleErr, titleErr);
    if (titleErr) firstInvalid = firstInvalid || el.title;

    var descErr = !description
      ? "Describe what you observed."
      : description.length > MAX_DESCRIPTION
        ? "Description must be at most " + MAX_DESCRIPTION + " characters."
        : "";
    setFieldError(el.description, el.descriptionErr, descErr);
    if (descErr) firstInvalid = firstInvalid || el.description;

    if (live && !el.ack.checked) {
      setFieldError(el.ack, el.ackErr, "Confirm the billed live run, or turn live off.");
      firstInvalid = firstInvalid || el.ack;
    } else {
      setFieldError(el.ack, el.ackErr, "");
    }

    if (live && checkSecrets()) {
      showFormError("Live run blocked: remove what looks like a credential first, or run locally.");
      firstInvalid = firstInvalid || el.description;
    }

    if (firstInvalid) { firstInvalid.focus(); return; }

    state.submitting = true;
    el.submit.disabled = true;
    var label = el.submit.textContent;
    el.submit.textContent = "Queuing\u2026";

    createJob({ title: title, description: description, severity: severity, live: live })
      .then(function (job) {
        el.form.reset();
        resetFormState();
        state.filter = "all";
        syncFilterButtons();
        announce("Queued " + (job.live ? "billed live run" : "local run") + ": " + job.title);
        select(job.id, false);
        var item = el.list.querySelector('[data-job-id="' + cssEscape(job.id) + '"]');
        if (item) item.focus({ preventScroll: false });
        schedule(400);
      }, function (err) {
        showFormError(err.message);
        el.submit.textContent = label;
      })
      .then(function () {
        state.submitting = false;
        el.submit.disabled = false;
        syncLiveUI();
      });
  }

  function resetFormState() {
    [[el.title, el.titleErr], [el.description, el.descriptionErr], [el.ack, el.ackErr]].forEach(function (pair) {
      setFieldError(pair[0], pair[1], "");
    });
    showFormError("");
    var medium = $("sev-medium");
    if (medium) medium.checked = true;
    el.live.checked = false;
    syncLiveUI();
  }

  function loadExamples() {
    if (state.submitting) return;
    state.submitting = true;
    var button = el.loadExamples;
    button.disabled = true;
    el.examplesError.hidden = true;
    var created = [];

    var chain = Promise.resolve();
    EXAMPLES.forEach(function (ex, idx) {
      chain = chain.then(function () {
        button.textContent = "Adding " + (idx + 1) + " of " + EXAMPLES.length + "\u2026";
        return createJob({ title: ex.title, description: ex.description, severity: ex.severity, live: false })
          .then(function (job) { created.push(job); });
      });
    });

    chain.then(function () {
      announce("Example batch queued: " + created.length + " findings on the local engine.");
    }, function (err) {
      el.examplesError.textContent = (created.length
        ? "Added " + created.length + " of " + EXAMPLES.length + ". "
        : "") + err.message;
      el.examplesError.hidden = false;
    }).then(function () {
      state.submitting = false;
      button.disabled = false;
      button.textContent = "Load example batch (3 findings)";
      if (created.length) {
        state.filter = "all";
        syncFilterButtons();
        select(created[0].id, false);
        var item = el.list.querySelector('[data-job-id="' + cssEscape(created[0].id) + '"]');
        if (item) item.focus();
        schedule(400);
      } else {
        render();
      }
    });
  }

  function syncFilterButtons() {
    document.querySelectorAll(".filter").forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.dataset.filter === state.filter ? "true" : "false");
    });
  }

  function focusIntake(event) {
    if (event) event.preventDefault();
    el.intake.scrollIntoView({ block: "start", behavior: prefersReducedMotion() ? "auto" : "smooth" });
    el.title.focus({ preventScroll: true });
  }

  function readHash() {
    var m = /^#job=(.+)$/.exec(location.hash);
    if (!m) return null;
    try { return decodeURIComponent(m[1]); } catch (e) { return null; }
  }

  // ---------------------------------------------------------------- boot

  function init() {
    el = {
      announcer: $("announcer"),
      livePill: $("live-pill"),
      livePillText: $("live-pill-text"),
      sync: $("sync"),
      count_total: $("count-total"),
      count_queued: $("count-queued"),
      count_running: $("count-running"),
      count_done: $("count-done"),
      count_failed: $("count-failed"),
      filters: $("filters"),
      boardLoading: $("board-loading"),
      boardEmpty: $("board-empty"),
      list: $("job-list"),
      filterEmpty: $("filter-empty"),
      loadExamples: $("load-examples"),
      examplesError: $("examples-error"),
      detail: $("detail"),
      detailBody: $("detail-body"),
      intake: $("intake"),
      form: $("finding-form"),
      title: $("f-title"),
      titleErr: $("f-title-err"),
      description: $("f-description"),
      descriptionErr: $("f-description-err"),
      live: $("f-live"),
      liveHelp: $("f-live-help"),
      liveWarning: $("live-warning"),
      ack: $("f-ack"),
      ackErr: $("f-ack-err"),
      secretHint: $("secret-hint"),
      formError: $("form-error"),
      submit: $("submit-btn")
    };

    el.form.addEventListener("submit", onSubmit);
    el.form.addEventListener("reset", function () { window.setTimeout(resetFormState, 0); });
    el.live.addEventListener("change", syncLiveUI);
    el.ack.addEventListener("change", function () { if (el.ack.checked) setFieldError(el.ack, el.ackErr, ""); });
    el.title.addEventListener("input", function () {
      if (el.title.value.trim()) setFieldError(el.title, el.titleErr, "");
      checkSecrets();
    });
    el.description.addEventListener("input", function () {
      if (el.description.value.trim()) setFieldError(el.description, el.descriptionErr, "");
      checkSecrets();
    });

    el.loadExamples.addEventListener("click", loadExamples);
    $("jump-intake").addEventListener("click", focusIntake);
    $("empty-write").addEventListener("click", focusIntake);

    el.filters.addEventListener("click", function (event) {
      var btn = event.target.closest(".filter");
      if (!btn) return;
      state.filter = btn.dataset.filter;
      syncFilterButtons();
      renderList();
    });

    el.detail.addEventListener("click", function (event) {
      var back = event.target.closest('[data-role="back"]');
      if (!back) return;
      event.preventDefault();
      var current = state.selectedId;
      $("board").scrollIntoView({ block: "start", behavior: prefersReducedMotion() ? "auto" : "smooth" });
      var item = current && el.list.querySelector('[data-job-id="' + cssEscape(current) + '"]');
      if (item) item.focus({ preventScroll: true }); else $("board").focus({ preventScroll: true });
    });

    document.addEventListener("visibilitychange", function () {
      if (document.hidden) {
        window.clearTimeout(state.pollTimer);
        renderSync();
      } else {
        poll();
      }
    });

    window.addEventListener("hashchange", function () {
      var id = readHash();
      if (id && id !== state.selectedId) select(id, false);
    });

    state.selectedId = readHash();
    syncLiveUI();
    poll();
    window.setInterval(tick, 1000);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
