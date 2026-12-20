/* Firebreak benchmark page. Reads /benchmark.json, renders with textContent only. */
(function () {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";
  var OUTCOMES = {
    first_pass: { label: "First pass", rank: 0 },
    after_repair: { label: "After repair", rank: 1 },
    truncated: { label: "Truncated", rank: 2 }
  };
  var METRICS = {
    tokens: { label: "Fireworks tokens per case, failed attempts included.", unit: "tokens" },
    seconds: { label: "Summed CLI seconds per case, including model calls, review and local test runs.", unit: "s" },
    tests: { label: "Targeted tests per case. Verified cases passed all of them in the independent Docker rerun.", unit: "tests" }
  };

  var state = {
    data: null,
    filter: "all",
    query: "",
    sort: { key: "outcome", dir: 1 },
    metric: "tokens",
    open: {}
  };

  var $ = function (id) { return document.getElementById(id); };
  var fmtInt = function (n) { return Number(n).toLocaleString("en-US"); };
  var fmtSec = function (n) { return Number(n).toFixed(1); };

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }
  function svg(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, String(attrs[k])); });
    return node;
  }

  /* ---- validation: every URL we render is rebuilt from checked parts ---- */
  var RE_REPO = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
  var RE_SHA = /^[0-9a-f]{40}$/;
  var RE_PATH = /^[A-Za-z0-9_][A-Za-z0-9_./-]*$/;
  var RE_ID = /^[a-z0-9_]+$/;

  function ghRepo(repo) { return RE_REPO.test(repo) ? "https://github.com/" + repo : null; }
  function ghCommit(repo, sha) {
    return RE_REPO.test(repo) && RE_SHA.test(sha) ? "https://github.com/" + repo + "/commit/" + sha : null;
  }
  function ghBlob(repo, sha, path) {
    if (!RE_REPO.test(repo) || !RE_SHA.test(sha) || !path || !RE_PATH.test(path) || path.indexOf("..") !== -1) return null;
    return "https://github.com/" + repo + "/blob/" + sha + "/" + path;
  }
  function issueLinks(repo, ref) {
    if (!ref || repo !== "python/cpython") return [];
    var out = [];
    ref.split("/").forEach(function (part) {
      var t = part.trim();
      var m;
      if ((m = /^bpo-(\d+)$/.exec(t))) out.push({ text: t, href: "https://bugs.python.org/issue" + m[1] });
      else if ((m = /^gh-(\d+)$/.exec(t))) out.push({ text: t, href: "https://github.com/python/cpython/issues/" + m[1] });
      else if ((m = /^GH-(\d+)$/.exec(t))) out.push({ text: t, href: "https://github.com/python/cpython/pull/" + m[1] });
    });
    return out;
  }

  function validCase(c) {
    return c && RE_ID.test(c.id) && RE_REPO.test(c.repo) && RE_SHA.test(c.fix_sha) && RE_SHA.test(c.parent_sha) &&
      OUTCOMES[c.outcome] && typeof c.tokens === "number" && typeof c.seconds === "number" &&
      typeof c.tests === "number" && Array.isArray(c.tests_detail) &&
      c.commit_url === ghCommit(c.repo, c.fix_sha);
  }

  function extLink(href, text, cls) {
    var a = el("a", cls || "ext", text);
    a.href = href;
    a.rel = "noopener noreferrer";
    a.target = "_blank";
    var arrow = el("span", "arrow", "\u2197");
    arrow.setAttribute("aria-hidden", "true");
    a.appendChild(arrow);
    var sr = el("span", "visually-hidden", " (opens in a new tab)");
    a.appendChild(sr);
    return a;
  }

  function badge(outcome) {
    var b = el("span", "badge badge-" + outcome, OUTCOMES[outcome].label);
    return b;
  }

  function shortName(c) {
    var name = c.repo.split("/")[1];
    if (c.upstream_path) {
      var file = c.upstream_path.split("/").pop().replace(/\.py$/, "");
      if (file && file !== name) return name + " \u00b7 " + file;
    }
    return name;
  }

  /* ---- headline ---- */
  function renderKpis(t) {
    var map = {
      verified: fmtInt(t.verified), cases: fmtInt(t.cases), first_pass: fmtInt(t.first_pass),
      after_repair: fmtInt(t.after_repair), truncated: fmtInt(t.truncated), tests: fmtInt(t.tests),
      tokens: fmtInt(t.tokens), upstream_exact: fmtInt(t.upstream_exact)
    };
    document.querySelectorAll("[data-k]").forEach(function (node) {
      var k = node.getAttribute("data-k");
      if (map[k] !== undefined) node.textContent = map[k];
    });
    $("hero-score").textContent = t.verified + " of " + t.cases;
    if (state.data.scope && state.data.scope.docker_image) $("docker-image").textContent = state.data.scope.docker_image;
    if (t.seconds_basis) $("timing-basis").textContent = "Seconds are summed CLI times per case (" + fmtSec(t.seconds) + " s in all, median " + fmtSec(t.median_seconds) + " s). " + t.seconds_basis;
  }

  function renderStrip(cases) {
    var strip = $("strip");
    strip.textContent = "";
    var ordered = cases.slice().sort(function (a, b) { return OUTCOMES[a.outcome].rank - OUTCOMES[b.outcome].rank; });
    ordered.forEach(function (c) {
      var item = el("div", "strip-item");
      item.setAttribute("role", "listitem");
      var btn = el("button", "strip-seg seg-" + c.outcome);
      btn.type = "button";
      btn.title = shortName(c) + ": " + OUTCOMES[c.outcome].label;
      btn.setAttribute("aria-label", c.title + ", " + c.repo + ": " + OUTCOMES[c.outcome].label + ". Show case.");
      btn.addEventListener("click", function () { revealCase(c.id); });
      item.appendChild(btn);
      strip.appendChild(item);
    });
  }

  /* ---- chart ---- */
  function median(values) {
    var s = values.slice().sort(function (a, b) { return a - b; });
    var m = Math.floor(s.length / 2);
    return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
  }

  function renderChart() {
    var metric = state.metric;
    var cases = state.data.cases.slice().sort(function (a, b) {
      return (b[metric] - a[metric]) || a.title.localeCompare(b.title);
    });
    var max = Math.max.apply(null, cases.map(function (c) { return c[metric]; })) || 1;
    var med = median(cases.map(function (c) { return c[metric]; }));
    var medPct = (med / max) * 100;
    var list = $("chart");
    list.textContent = "";
    cases.forEach(function (c) {
      var li = el("li", "bar-row");
      var btn = el("button", "bar-btn");
      btn.type = "button";
      var val = metric === "seconds" ? fmtSec(c[metric]) + " s" : fmtInt(c[metric]);
      btn.setAttribute("aria-label", c.title + " (" + c.repo + "): " + val + " " + (metric === "seconds" ? "" : METRICS[metric].unit) + ", " + OUTCOMES[c.outcome].label + ". Show case.");
      var label = el("span", "bar-label");
      label.appendChild(el("span", "bar-name", shortName(c)));
      label.appendChild(el("span", "bar-title", c.title));
      var track = svg("svg", { "class": "bar-track", viewBox: "0 0 100 10", preserveAspectRatio: "none", "aria-hidden": "true", focusable: "false" });
      var pct = Math.max(0.6, (c[metric] / max) * 100);
      track.appendChild(svg("rect", { x: 0, y: 0, width: 100, height: 10, "class": "bar-bg" }));
      track.appendChild(svg("rect", { x: 0, y: 0, width: pct.toFixed(2), height: 10, "class": "bar-fill fill-" + c.outcome }));
      track.appendChild(svg("line", { x1: medPct.toFixed(2), x2: medPct.toFixed(2), y1: 0, y2: 10, "class": "bar-median", "vector-effect": "non-scaling-stroke" }));
      var value = el("span", "bar-value", val);
      btn.appendChild(label);
      btn.appendChild(track);
      btn.appendChild(value);
      btn.addEventListener("click", function () { revealCase(c.id); });
      li.appendChild(btn);
      list.appendChild(li);
    });
    $("chart-sub").textContent = METRICS[metric].label;
    var medText = metric === "seconds" ? fmtSec(med) + " s" : fmtInt(med) + " " + METRICS[metric].unit;
    $("chart-note").textContent = "Dashed rule: median, " + medText + ". Sorted high to low. Bars share one linear scale from zero.";
  }

  /* ---- table ---- */
  function matches(c) {
    if (state.filter === "verified" && !c.verified) return false;
    if (state.filter !== "all" && state.filter !== "verified" && c.outcome !== state.filter) return false;
    var q = state.query;
    if (!q) return true;
    var hay = [c.title, c.repo, c.id, c.upstream_path || "", c.issue_ref || "", c.model || ""].join(" ").toLowerCase();
    return q.split(/\s+/).every(function (w) { return hay.indexOf(w) !== -1; });
  }

  function compare(a, b) {
    var k = state.sort.key;
    var d = state.sort.dir;
    var r;
    if (k === "title") r = a.title.localeCompare(b.title);
    else if (k === "outcome") r = OUTCOMES[a.outcome].rank - OUTCOMES[b.outcome].rank;
    else r = a[k] - b[k];
    if (r === 0) r = a.repo.localeCompare(b.repo) || a.title.localeCompare(b.title);
    return r * d;
  }

  function renderCounts() {
    var cs = state.data.cases;
    var counts = {
      all: cs.length,
      verified: cs.filter(function (c) { return c.verified; }).length,
      first_pass: 0, after_repair: 0, truncated: 0
    };
    cs.forEach(function (c) { counts[c.outcome] += 1; });
    document.querySelectorAll("[data-count]").forEach(function (n) { n.textContent = counts[n.getAttribute("data-count")]; });
  }

  function renderRows() {
    var tbody = $("rows");
    tbody.textContent = "";
    var rows = state.data.cases.filter(matches).sort(compare);
    rows.forEach(function (c) {
      var tr = el("tr", "row row-" + c.outcome);
      tr.id = "case-" + c.id;
      var open = !!state.open[c.id];

      var tdCase = el("td", "c-case");
      tdCase.setAttribute("data-label", "Case");
      var toggle = el("button", "row-toggle");
      toggle.type = "button";
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      toggle.setAttribute("aria-controls", "detail-" + c.id);
      var chev = el("span", "chev");
      chev.setAttribute("aria-hidden", "true");
      toggle.appendChild(chev);
      var tt = el("span", "row-text");
      tt.appendChild(el("span", "row-title", c.title));
      tt.appendChild(el("span", "row-repo", c.repo));
      toggle.appendChild(tt);
      toggle.addEventListener("click", function () { toggleCase(c.id); });
      tdCase.appendChild(toggle);
      tr.appendChild(tdCase);

      var tdOut = el("td", "c-outcome");
      tdOut.setAttribute("data-label", "Outcome");
      tdOut.appendChild(badge(c.outcome));
      tr.appendChild(tdOut);

      [["attempts", fmtInt(c.attempts)], ["tests", fmtInt(c.tests)], ["tokens", fmtInt(c.tokens)], ["seconds", fmtSec(c.seconds)]]
        .forEach(function (p) {
          var td = el("td", "num c-" + p[0], p[1]);
          td.setAttribute("data-label", p[0].charAt(0).toUpperCase() + p[0].slice(1));
          tr.appendChild(td);
        });
      tbody.appendChild(tr);

      var dtr = el("tr", "detail-row");
      dtr.id = "detail-" + c.id;
      dtr.hidden = !open;
      var dtd = el("td");
      dtd.colSpan = 6;
      if (open) dtd.appendChild(renderDetail(c));
      dtr.appendChild(dtd);
      tbody.appendChild(dtr);
    });
    $("empty").hidden = rows.length !== 0;
    $("status").textContent = "Showing " + rows.length + " of " + state.data.cases.length + " cases.";
  }

  function renderDetail(c) {
    var wrap = el("div", "detail");

    var head = el("div", "detail-head");
    head.appendChild(el("p", "detail-id", c.id));
    var links = el("p", "detail-links");
    links.appendChild(extLink(c.commit_url, "Upstream fix " + c.fix_sha.slice(0, 7)));
    var parent = ghCommit(c.repo, c.parent_sha);
    if (parent) links.appendChild(extLink(parent, "Parent " + c.parent_sha.slice(0, 7)));
    var blob = ghBlob(c.repo, c.parent_sha, c.upstream_path);
    if (blob) links.appendChild(extLink(blob, c.upstream_path + " before fix"));
    issueLinks(c.repo, c.issue_ref).forEach(function (i) { links.appendChild(extLink(i.href, i.text)); });
    var repo = ghRepo(c.repo);
    if (repo) links.appendChild(extLink(repo, c.repo));
    head.appendChild(links);
    wrap.appendChild(head);

    var grid = el("div", "detail-grid");

    /* pipeline */
    var pipe = el("div", "detail-block");
    pipe.appendChild(el("h3", "detail-h", "Run"));
    var steps = el("ol", "steps");
    function step(kind, text, sub) {
      var li = el("li", "step step-" + kind);
      li.appendChild(el("span", "step-text", text));
      if (sub) li.appendChild(el("span", "step-sub", sub));
      steps.appendChild(li);
    }
    if (c.outcome === "truncated") {
      step("fail", "Proposal 1 truncated", "Model output hit the token limit. No candidate, so no Claude review or Docker run.");
    } else {
      c.review_verdicts.forEach(function (v, i) {
        step("info", i === 0 ? "Proposal" : "Repair " + i);
        step(v === "approve" ? "ok" : "warn", "Claude: " + v);
      });
      var passed = c.tests_detail.filter(function (t) { return t.patched === "pass"; }).length;
      step(c.verified ? "ok" : "fail", "Docker rerun: " + passed + " of " + c.tests + " passed",
        c.patch_exported ? "Exported patch applied to a clean copy" : null);
    }
    pipe.appendChild(steps);
    if (c.error) pipe.appendChild(el("p", "detail-error", c.error));
    if (c.outcome === "truncated") pipe.appendChild(el("p", "detail-note", "Counted as a failure. A later separate retest is excluded from this score."));
    grid.appendChild(pipe);

    /* facts */
    var facts = el("div", "detail-block");
    facts.appendChild(el("h3", "detail-h", "Numbers"));
    var dl = el("dl", "mini");
    [
      ["Outcome", OUTCOMES[c.outcome].label],
      ["Model", c.model || "Not recorded"],
      ["Fireworks calls", fmtInt(c.fw_calls)],
      ["Claude reviews", fmtInt(c.reviews)],
      ["Tokens", fmtInt(c.tokens)],
      ["CLI seconds", fmtSec(c.seconds)],
      ["Baseline failing", c.baseline_failing + " of " + c.tests],
      ["Upstream match", c.verified ? (c.upstream_exact ? "Byte-identical" : "Differs in bytes") : "No patch"],
      ["Run group", c.group]
    ].forEach(function (p) {
      var row = el("div");
      row.appendChild(el("dt", null, p[0]));
      row.appendChild(el("dd", null, p[1]));
      dl.appendChild(row);
    });
    facts.appendChild(dl);
    grid.appendChild(facts);

    /* tests */
    var tests = el("div", "detail-block detail-tests");
    tests.appendChild(el("h3", "detail-h", "Targeted tests"));
    var tl = el("table", "tests");
    var thead = el("thead");
    var hr = el("tr");
    ["Test", "Pre-fix", "Patched"].forEach(function (h) { var th = el("th", null, h); th.scope = "col"; hr.appendChild(th); });
    thead.appendChild(hr);
    tl.appendChild(thead);
    var tb = el("tbody");
    c.tests_detail.forEach(function (t) {
      var r = el("tr");
      var tn = el("td", "t-name");
      // Break long test names after underscores/dots instead of mid-word.
      String(t.name).split(/([_.])/).forEach(function (part) {
        if (!part) return;
        tn.appendChild(document.createTextNode(part));
        if (part === "_" || part === ".") tn.appendChild(document.createElement("wbr"));
      });
      r.appendChild(tn);
      r.appendChild(el("td", "t-res res-" + t.baseline, t.baseline));
      r.appendChild(el("td", "t-res res-" + (t.patched || "none"), t.patched || "\u2014"));
      tb.appendChild(r);
    });
    tl.appendChild(tb);
    tests.appendChild(tl);
    grid.appendChild(tests);

    wrap.appendChild(grid);
    return wrap;
  }

  function toggleCase(id, forceOpen) {
    var open = forceOpen === true ? true : !state.open[id];
    if (open) state.open[id] = true; else delete state.open[id];
    var tr = $("case-" + id);
    var dtr = $("detail-" + id);
    if (!tr || !dtr) return;
    tr.querySelector(".row-toggle").setAttribute("aria-expanded", open ? "true" : "false");
    tr.classList.toggle("is-open", open);
    dtr.hidden = !open;
    var td = dtr.firstChild;
    td.textContent = "";
    if (open) {
      var c = state.data.cases.filter(function (x) { return x.id === id; })[0];
      td.appendChild(renderDetail(c));
      history.replaceState(null, "", "#case-" + id);
    } else if (location.hash === "#case-" + id) {
      history.replaceState(null, "", location.pathname);
    }
  }

  function revealCase(id) {
    var c = state.data.cases.filter(function (x) { return x.id === id; })[0];
    if (!c) return;
    if (!matches(c)) {
      state.filter = "all";
      state.query = "";
      $("q").value = "";
      syncChips();
    }
    state.open[id] = true;
    renderRows();
    toggleCase(id, true);
    var tr = $("case-" + id);
    var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    tr.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
    tr.querySelector(".row-toggle").focus({ preventScroll: true });
  }

  function syncChips() {
    document.querySelectorAll("#filters .chip").forEach(function (b) {
      b.setAttribute("aria-pressed", b.getAttribute("data-filter") === state.filter ? "true" : "false");
    });
  }

  function syncSortHeaders() {
    document.querySelectorAll("#cases th[data-sort]").forEach(function (th) {
      var k = th.getAttribute("data-sort");
      th.setAttribute("aria-sort", k === state.sort.key ? (state.sort.dir === 1 ? "ascending" : "descending") : "none");
    });
  }

  function bind() {
    document.querySelectorAll("#filters .chip").forEach(function (b) {
      b.addEventListener("click", function () {
        state.filter = b.getAttribute("data-filter");
        syncChips();
        renderRows();
      });
    });
    var qTimer;
    $("q").addEventListener("input", function (e) {
      clearTimeout(qTimer);
      var v = e.target.value;
      qTimer = setTimeout(function () { state.query = v.trim().toLowerCase(); renderRows(); }, 80);
    });
    document.querySelectorAll("#cases th[data-sort] button").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var k = btn.parentNode.getAttribute("data-sort");
        if (state.sort.key === k) state.sort.dir = -state.sort.dir;
        else state.sort = { key: k, dir: (k === "title" || k === "outcome") ? 1 : -1 };
        syncSortHeaders();
        renderRows();
      });
    });
    document.querySelectorAll(".seg button[data-metric]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.metric = btn.getAttribute("data-metric");
        document.querySelectorAll(".seg button[data-metric]").forEach(function (b) {
          b.setAttribute("aria-pressed", b === btn ? "true" : "false");
        });
        renderChart();
      });
    });
    window.addEventListener("hashchange", openFromHash);
  }

  function openFromHash() {
    var m = /^#case-([a-z0-9_]+)$/.exec(location.hash);
    if (m) revealCase(m[1]);
  }

  function fail(msg) {
    var s = $("status");
    s.textContent = msg;
    s.classList.add("is-error");
  }

  function init() {
    bind();
    fetch("/benchmark.json", { credentials: "same-origin", cache: "no-cache" })
      .then(function (r) {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(function (data) {
        if (!data || !Array.isArray(data.cases) || !data.totals) throw new Error("bad shape");
        var good = data.cases.filter(validCase);
        if (good.length !== data.cases.length) throw new Error("invalid case records");
        state.data = data;
        renderKpis(data.totals);
        renderStrip(data.cases);
        renderChart();
        renderCounts();
        syncSortHeaders();
        renderRows();
        document.body.classList.add("is-ready");
        openFromHash();
      })
      .catch(function () {
        fail("Benchmark data could not be loaded. The headline figures above come from the same run file.");
      });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
