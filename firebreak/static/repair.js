/* Firebreak repair demo. Everything shown comes from /api/demo; nothing is simulated.
   DOM is built with createElement/textContent only: no HTML string sinks. */
(function () {
  "use strict";

  var POLL_MS = 1000;
  var POLL_MAX_FAILS = 4;
  var MODES = { local: "Preset fix", regression: "Broken patch", live: "Live repair (Fireworks + Claude)" };
  var STATUS_TEXT = { running: "Running", verified: "Verified", rejected: "Rejected", failed: "Failed" };
  var TERMINAL = { verified: true, rejected: true, failed: true };
  var PROBLEM_RE = /\+=\s*item\[\s*["']unit_price["']\s*\]\s*$/;
  var PY_KEYWORDS = toSet("False None True and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield");
  var PY_BUILTINS = toSet("abs all any bool dict enumerate float int isinstance len list max min print range round set sorted str sum tuple zip ValueError TypeError KeyError Exception self");

  var el = {};
  var state = {
    loaded: false,
    liveAvailable: false,
    run: null,
    posting: false,
    pollTimer: null,
    pollFails: 0,
    pollingId: null,
    lastAnnounced: "",
    startedHere: null,
    lastStatus: null
  };

  function toSet(words) {
    var set = Object.create(null);
    words.split(" ").forEach(function (w) { set[w] = true; });
    return set;
  }

  function $(id) { return document.getElementById(id); }

  function node(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

  /* Leading indentation width in columns (tab = 4). Wrapped code lines use it as a
     hanging indent so continuation rows stay visibly nested under their line. */
  function leadCols(line) {
    var m = /^[ \t]*/.exec(line)[0];
    var cols = 0;
    for (var i = 0; i < m.length; i += 1) cols += m.charAt(i) === "\t" ? 4 - (cols % 4) : 1;
    return { chars: m.length, cols: cols };
  }

  function setIndent(n, cols) {
    // CSSOM custom property (allowed by style-src 'self'; no style attribute in markup).
    n.style.setProperty("--indent", String(Math.min(cols, 40)));
  }

  /* Monospace identifier text that may break after underscores and dots. */
  function breakable(parent, text) {
    text.split(/([_.])/).forEach(function (part) {
      if (!part) return;
      parent.appendChild(document.createTextNode(part));
      if (part === "_" || part === ".") parent.appendChild(document.createElement("wbr"));
    });
    return parent;
  }

  function announce(msg) {
    if (!msg || msg === state.lastAnnounced) return;
    state.lastAnnounced = msg;
    el.announcer.textContent = "";
    window.setTimeout(function () { el.announcer.textContent = msg; }, 40);
  }

  /* ---------- API ---------- */

  function api(method, url, body) {
    var opts = { method: method, headers: { "Accept": "application/json" }, credentials: "same-origin", cache: "no-store" };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    return fetch(url, opts).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
        if (!res.ok) {
          var msg = data && typeof data.error === "string" && data.error ? data.error : "Request failed (HTTP " + res.status + ")";
          var err = new Error(msg);
          err.status = res.status;
          throw err;
        }
        if (data === null || typeof data !== "object") throw new Error("The server sent an unreadable response.");
        return data;
      });
    }, function () {
      throw new Error("Could not reach the Firebreak server.");
    });
  }

  function str(v) { return typeof v === "string" ? v : ""; }
  function num(v) { return typeof v === "number" && isFinite(v) ? v : null; }

  function results(v) {
    var out = [];
    if (!v || typeof v !== "object" || Array.isArray(v)) return out;
    Object.keys(v).forEach(function (k) {
      var r = v[k];
      if (r === "pass" || r === "fail") out.push([k, r]);
    });
    return out;
  }

  function normalizeRun(r) {
    if (!r || typeof r !== "object" || typeof r.id !== "string" || !r.id) return null;
    var status = TERMINAL[r.status] || r.status === "running" ? r.status : "failed";
    return {
      id: r.id,
      mode: MODES[r.mode] ? r.mode : "local",
      status: status,
      stage: str(r.stage),
      elapsed: num(r.elapsed_ms),
      before: results(r.before),
      after: results(r.after),
      patch: str(r.patch),
      error: str(r.error),
      model: str(r.model),
      tokens: num(r.tokens),
      review: str(r.review),
      rounds: num(r.rounds)
    };
  }

  /* ---------- Source rendering ---------- */

  function tokenizeLine(line, inString) {
    // Returns {tokens:[[cls,text]], inString:false|'"""'|"'''"} for one line of Python.
    var toks = [];
    var i = 0;
    var n = line.length;
    function push(cls, text) { if (text) toks.push([cls, text]); }

    if (inString) {
      var end = line.indexOf(inString);
      if (end === -1) { push("t-str", line); return { tokens: toks, inString: inString }; }
      push("t-str", line.slice(0, end + 3));
      i = end + 3;
      inString = false;
    }

    var prevWord = "";
    while (i < n) {
      var ch = line.charAt(i);
      var rest = line.slice(i);
      var m;
      if (ch === "#") { push("t-com", rest); break; }
      if ((m = /^[rRbBuUfF]{0,2}("""|''')/.exec(rest))) {
        var q = m[1];
        var close = line.indexOf(q, i + m[0].length);
        if (close === -1) { push("t-str", rest); inString = q; break; }
        push("t-str", line.slice(i, close + 3));
        i = close + 3;
        continue;
      }
      if ((m = /^[rRbBuUfF]{0,2}("(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?)/.exec(rest)) && (m[0].charAt(0) === '"' || m[0].charAt(0) === "'" || /^[rRbBuUfF]+["']/.test(m[0]))) {
        push("t-str", m[0]); i += m[0].length; continue;
      }
      if ((m = /^@[A-Za-z_][\w.]*/.exec(rest))) { push("t-dec", m[0]); i += m[0].length; continue; }
      if ((m = /^(?:0[xX][0-9a-fA-F_]+|\d[\d_]*\.?\d*(?:[eE][+-]?\d+)?|\.\d+)/.exec(rest))) {
        push("t-num", m[0]); i += m[0].length; continue;
      }
      if ((m = /^[A-Za-z_]\w*/.exec(rest))) {
        var w = m[0];
        var cls = "";
        if (prevWord === "def" || prevWord === "class") cls = "t-def";
        else if (PY_KEYWORDS[w]) cls = "t-kw";
        else if (PY_BUILTINS[w]) cls = "t-bi";
        push(cls, w);
        prevWord = w;
        i += w.length;
        continue;
      }
      if ((m = /^\s+/.exec(rest))) { push("", m[0]); i += m[0].length; continue; }
      if ((m = /^(?:\+=|-=|\*=|\/=|==|!=|<=|>=|->|[-+*\/%<>=])/.exec(rest))) { push("t-op", m[0]); i += m[0].length; prevWord = ""; continue; }
      push("t-pun", ch);
      prevWord = "";
      i += 1;
    }
    return { tokens: toks, inString: inString };
  }

  /* The top-level function around line `at`: its def line through its last non-blank line. */
  function functionRange(lines, at) {
    var start = at;
    while (start > 0 && !/^(?:async\s+)?def\s|^class\s/.test(lines[start])) start -= 1;
    var end = at;
    for (var i = at + 1; i < lines.length; i += 1) {
      if (/^\S/.test(lines[i])) break;
      if (lines[i].trim()) end = i;
    }
    return [start, end];
  }

  function foldRow(text) {
    var li = node("li", "code-fold");
    li.setAttribute("aria-hidden", "true");
    li.appendChild(node("span", "ln", "\u22ef"));
    li.appendChild(node("span", "fold-text", text));
    return li;
  }

  function setCollapsed(collapsed) {
    el.code.setAttribute("data-collapsed", collapsed ? "true" : "false");
    el.codeToggle.setAttribute("aria-expanded", collapsed ? "false" : "true");
    el.codeToggle.querySelector("use").setAttribute("href", collapsed ? "#i-unfold" : "#i-fold");
    el.codeToggleText.textContent = collapsed ? "Full file \u00b7 " + state.sourceLines + " lines" : "Only " + state.focusName;
  }

  function renderSource(source) {
    clear(el.code);
    el.code.removeAttribute("aria-busy");
    var lines = source.replace(/\r\n?/g, "\n").replace(/\n$/, "").split("\n");
    var inString = false;
    var problemAt = -1;
    for (var p = 0; p < lines.length; p += 1) { if (PROBLEM_RE.test(lines[p])) { problemAt = p; break; } }
    var range = problemAt >= 0 ? functionRange(lines, problemAt) : [0, lines.length - 1];
    if (range[0] > 0) {
      el.code.appendChild(foldRow("Lines 1\u2013" + range[0] + " hidden"));
    }
    lines.forEach(function (line, idx) {
      var li = node("li", "code-line");
      if (idx < range[0] || idx > range[1]) li.classList.add("is-outside");
      var num = node("span", "ln", idx + 1);
      num.setAttribute("aria-hidden", "true");
      var src = node("span", "src");
      var res = tokenizeLine(line, inString);
      inString = res.inString;
      var lead = leadCols(line);
      var skip = lead.chars;
      setIndent(src, lead.cols);
      res.tokens.forEach(function (t) {
        var text = t[1];
        if (skip > 0) {
          var cut = Math.min(skip, text.length);
          text = text.slice(cut);
          skip -= cut;
        }
        if (!text) return;
        if (t[0]) src.appendChild(node("span", t[0], text));
        else src.appendChild(document.createTextNode(text));
      });
      if (!line) src.appendChild(document.createTextNode("\u200b"));
      li.appendChild(num);
      li.appendChild(src);
      if (idx === problemAt) {
        li.classList.add("is-problem");
        var sr = node("span", "visually-hidden", " (faulty line)");
        src.appendChild(sr);
      }
      el.code.appendChild(li);
      if (problemAt === idx) {
        var note = node("li", "code-note");
        note.setAttribute("aria-hidden", "true");
        note.appendChild(node("span", "ln", ""));
        var msg = node("span", "note-msg");
        msg.appendChild(node("span", "note-arrow", "\u2191"));
        setIndent(msg, lead.cols);
        msg.appendChild(document.createTextNode(" adds unit_price once per line item; quantity is never used"));
        note.appendChild(msg);
        el.code.appendChild(note);
      }
    });
    if (range[1] < lines.length - 1) {
      el.code.appendChild(foldRow("Lines " + (range[1] + 2) + "\u2013" + lines.length + " hidden"));
    }
    state.sourceLines = lines.length;
    if (problemAt >= 0) {
      var m = /def\s+([A-Za-z_]\w*)/.exec(lines[range[0]]);
      state.focusName = m ? m[1] : "the faulty function";
      el.fileFlag.hidden = false;
      el.fileFlag.textContent = "Line " + (problemAt + 1);
      el.issueLoc.textContent = "Open issue \u00b7 app.py, line " + (problemAt + 1);
      el.codeFoot.hidden = true;
      el.codeToggle.hidden = range[0] === 0 && range[1] === lines.length - 1;
      setCollapsed(!el.codeToggle.hidden);
    } else {
      el.fileFlag.hidden = true;
      el.codeToggle.hidden = true;
      el.code.setAttribute("data-collapsed", "false");
      el.codeFoot.hidden = false;
      el.codeFoot.textContent = "Demo source as served by this Firebreak instance. The expected faulty line was not found.";
    }
  }

  /* ---------- Run rendering ---------- */

  function shortTest(id) {
    var parts = id.split(/[.:]+/);
    return parts[parts.length - 1] || id;
  }

  function resultBadge(r) {
    if (!r) return node("span", "res res-none", "\u2014");
    var b = node("span", "res res-" + r);
    b.appendChild(node("span", "res-ico", r === "pass" ? "\u2713" : "\u2717"));
    b.appendChild(document.createTextNode(r === "pass" ? " pass" : " fail"));
    return b;
  }

  function countPass(list) {
    var p = 0;
    list.forEach(function (x) { if (x[1] === "pass") p += 1; });
    return p;
  }

  function fmtElapsed(ms) {
    if (ms === null) return "";
    if (ms < 1000) return ms + " ms";
    var s = ms / 1000;
    if (s < 60) return s.toFixed(1) + " s";
    return Math.floor(s / 60) + " min " + Math.round(s % 60) + " s";
  }

  function setStep(name, stepState, text) {
    var li = el.steps.querySelector('[data-step="' + name + '"]');
    if (!li) return;
    li.setAttribute("data-state", stepState);
    li.querySelector("[data-state-text]").textContent = text;
  }

  function renderSteps(run) {
    if (!run) {
      ["baseline", "patch", "retest", "verdict"].forEach(function (s) { setStep(s, "idle", ""); });
      return;
    }
    var running = run.status === "running";
    var hasBefore = run.before.length > 0;
    var hasPatch = !!run.patch;
    var hasAfter = run.after.length > 0;

    if (hasBefore) setStep("baseline", "done", countPass(run.before) + "/" + run.before.length + " pass");
    else setStep("baseline", running ? "active" : "skipped", running ? "waiting" : "not run");

    if (hasPatch) setStep("patch", "done", "ready");
    else if (hasAfter) setStep("patch", run.status === "rejected" ? "bad" : "done", "tested, not exported");
    else if (running && hasBefore) setStep("patch", "active", "waiting");
    else setStep("patch", running ? "idle" : "skipped", running ? "" : "none");

    if (hasAfter) setStep("retest", "done", countPass(run.after) + "/" + run.after.length + " pass");
    else if (running && hasPatch) setStep("retest", "active", "waiting");
    else setStep("retest", running ? "idle" : "skipped", running ? "" : "not run");

    if (run.status === "verified") setStep("verdict", "ok", "verified");
    else if (run.status === "rejected") setStep("verdict", "bad", "rejected");
    else if (run.status === "failed") setStep("verdict", "bad", "failed");
    else setStep("verdict", "idle", "");
  }

  function renderTests(run) {
    clear(el.testsBody);
    var beforeMap = Object.create(null);
    var afterMap = Object.create(null);
    var order = [];
    run.before.forEach(function (x) { beforeMap[x[0]] = x[1]; order.push(x[0]); });
    run.after.forEach(function (x) { afterMap[x[0]] = x[1]; if (!(x[0] in beforeMap)) order.push(x[0]); });

    if (!order.length) {
      var tr = node("tr", "tests-empty");
      var td = node("td", "", run.status === "running" ? "Waiting for the first test run in Docker…" : "No test results were reported.");
      td.colSpan = 3;
      tr.appendChild(td);
      el.testsBody.appendChild(tr);
      el.testsSummary.textContent = "";
      return;
    }

    order.forEach(function (id) {
      var b = beforeMap[id];
      var a = afterMap[id];
      var tr = node("tr");
      if (b === "fail" && a === "pass") tr.className = "row-fixed";
      else if (b === "pass" && a === "fail") tr.className = "row-broke";
      else if (a === "fail" || (!a && b === "fail")) tr.className = "row-fail";
      var th = node("th", "test-name");
      th.scope = "row";
      var code = breakable(node("code"), shortTest(id));
      code.title = id;
      th.appendChild(code);
      if (tr.className === "row-fixed") th.appendChild(node("span", "row-tag tag-fixed", "fixed"));
      if (tr.className === "row-broke") th.appendChild(node("span", "row-tag tag-broke", "regressed"));
      var tdb = node("td", "col-res");
      tdb.appendChild(resultBadge(b));
      var tda = node("td", "col-res");
      tda.appendChild(resultBadge(a));
      tr.appendChild(th);
      tr.appendChild(tdb);
      tr.appendChild(tda);
      el.testsBody.appendChild(tr);
    });

    var parts = [];
    if (run.before.length) parts.push("before " + countPass(run.before) + "/" + run.before.length);
    if (run.after.length) parts.push("after " + countPass(run.after) + "/" + run.after.length);
    el.testsSummary.textContent = parts.join("  \u00b7  ");
  }

  function renderDiff(run) {
    clear(el.diff);
    if (!run.patch) {
      el.diff.hidden = true;
      el.diffEmpty.hidden = false;
      el.diffEmpty.textContent = run.status === "running" ? "Waiting for a patch\u2026"
        : run.after.length ? "A candidate was applied and tested, but it was not accepted, so its diff is not exported. The proof download records the test results."
        : "No patch was produced.";
      el.diffSummary.textContent = "";
      return;
    }
    el.diff.hidden = false;
    el.diffEmpty.hidden = true;
    var add = 0;
    var del = 0;
    run.patch.replace(/\r\n?/g, "\n").replace(/\n$/, "").split("\n").forEach(function (line) {
      var cls = "d-ctx";
      if (/^(\+\+\+|---)( |$)/.test(line) || /^diff /.test(line) || /^index /.test(line)) cls = "d-file";
      else if (line.charAt(0) === "@") cls = "d-hunk";
      else if (line.charAt(0) === "+") { cls = "d-add"; add += 1; }
      else if (line.charAt(0) === "-") { cls = "d-del"; del += 1; }
      var li = node("li", cls);
      if (cls === "d-add" || cls === "d-del" || cls === "d-ctx") {
        var body = line.slice(1);
        var lead = leadCols(body);
        var text = node("span", "d-text", body.slice(lead.chars) || "\u200b");
        setIndent(text, lead.cols);
        li.appendChild(node("span", "d-sign", line.charAt(0) || " "));
        li.appendChild(text);
      } else {
        li.appendChild(node("span", "d-text", line || "\u200b"));
      }
      el.diff.appendChild(li);
    });
    el.diffSummary.textContent = "+" + add + "  \u2212" + del;
  }

  function renderFacts(run) {
    clear(el.facts);
    var facts = [];
    var live = run.mode === "live";
    // Offline modes report a fixed edit: no model, one "proposal", zero tokens. Show only real values.
    if (run.model) facts.push(["Model", run.model]);
    if (live && run.rounds) facts.push(["Proposals", String(run.rounds)]);
    if (run.tokens !== null && (live || run.tokens > 0)) facts.push(["Tokens", run.tokens.toLocaleString("en-US")]);
    var show = run.mode === "live" || facts.length > 0 || !!run.review;
    el.reviewCard.hidden = !show;
    el.reviewTitle.textContent = run.mode === "live" ? "Live run details" : "Run details";
    facts.forEach(function (f) {
      var wrap = node("div", "fact");
      wrap.appendChild(node("dt", "", f[0]));
      wrap.appendChild(node("dd", "mono", f[1]));
      el.facts.appendChild(wrap);
    });
    el.facts.hidden = facts.length === 0;
    el.reviewText.hidden = !run.review;
    clear(el.reviewText);
    if (run.review) {
      el.reviewText.appendChild(node("span", "review-label", "Claude review"));
      el.reviewText.appendChild(node("span", "review-body", run.review));
    }
  }

  function sentence(text) {
    var t = text.trim();
    if (!t) return t;
    t = t.charAt(0).toUpperCase() + t.slice(1);
    return /[.!?]$/.test(t) ? t : t + ".";
  }

  function verdictCopy(run) {
    var fixed = [];
    var broke = [];
    var beforeMap = Object.create(null);
    run.before.forEach(function (x) { beforeMap[x[0]] = x[1]; });
    run.after.forEach(function (x) {
      if (beforeMap[x[0]] === "fail" && x[1] === "pass") fixed.push(shortTest(x[0]));
      if (beforeMap[x[0]] === "pass" && x[1] === "fail") broke.push(shortTest(x[0]));
    });
    var stillFailing = run.after.filter(function (x) { return x[1] === "fail"; }).length;
    if (run.status === "verified") {
      return ["Patch verified",
        (fixed.length ? fixed.join(", ") + " now passes" : "The failing tests now pass") +
        (run.after.length ? ", and all " + run.after.length + " tests pass after the patch." : ".")];
    }
    if (run.status === "rejected") {
      var why = [];
      if (broke.length) why.push(broke.join(", ") + " passed before and fails after");
      if (stillFailing && !broke.length) why.push(stillFailing + " test" + (stillFailing === 1 ? " still fails" : "s still fail"));
      return ["Patch rejected", (why.length ? why.join("; ") + ". " : "") + sentence(run.error || "Firebreak refused to accept it, so no patch is offered for download.")];
    }
    return null;
  }

  function renderRun() {
    var run = state.run;
    var started = !!run;
    el.results.hidden = !started;
    el.runFoot.hidden = !started;
    el.resultsEmpty.hidden = started;
    renderSteps(run);

    if (!run) {
      el.runTitle.textContent = "Ready";
      el.runSub.hidden = false;
      el.runStatus.hidden = true;
      el.runElapsed.hidden = true;
      el.stageLine.hidden = true;
      el.verdict.hidden = true;
      el.resultsSub.textContent = "";
      el.run.setAttribute("data-status", "idle");
      el.progress.setAttribute("data-status", "idle");
      state.lastStatus = null;
      setRunError(null);
      syncButtons();
      return;
    }

    el.run.setAttribute("data-status", run.status);
    el.progress.setAttribute("data-status", run.status);
    el.runSub.hidden = true;
    el.runTitle.textContent = (run.status === "running" ? "Running \u00b7 " : "") + MODES[run.mode];
    el.resultsSub.textContent = MODES[run.mode] + " \u00b7 run " + run.id.slice(0, 8);
    el.runStatus.hidden = false;
    el.runStatus.textContent = STATUS_TEXT[run.status];
    el.runStatus.setAttribute("data-status", run.status);
    el.runElapsed.hidden = run.elapsed === null;
    el.runElapsed.textContent = fmtElapsed(run.elapsed);

    var running = run.status === "running";
    // The stage is progress detail: shown while running, and kept when a run fails before a verdict.
    el.stageLine.hidden = !run.stage || !(running || run.status === "failed");
    el.stageLine.setAttribute("data-running", running ? "true" : "false");
    el.stageText.textContent = run.stage ? (running ? "Stage: " : "Last stage: ") + run.stage : "";

    var v = verdictCopy(run);
    el.verdict.hidden = !v;
    if (v) {
      el.verdict.setAttribute("data-status", run.status);
      el.verdictTitle.textContent = v[0];
      el.verdictBody.textContent = v[1];
    }

    if (run.status === "failed") {
      setRunError("Run failed", sentence(run.error || "The run stopped before a verdict. No result is claimed."), false);
    } else if (!state.pollFails) {
      setRunError(null);
    }

    renderTests(run);
    renderDiff(run);
    renderFacts(run);

    var base = "/api/demo/" + encodeURIComponent(run.id);
    var proofOk = run.status === "verified" || run.status === "rejected";
    el.dlProof.hidden = !proofOk;
    el.dlPatch.hidden = run.status !== "verified";
    if (proofOk) {
      el.dlProof.href = base + "/proof";
      el.dlProof.setAttribute("download", "firebreak-proof-" + safeName(run.id) + ".json");
    } else el.dlProof.removeAttribute("href");
    if (run.status === "verified") {
      el.dlPatch.href = base + "/patch";
      el.dlPatch.setAttribute("download", "firebreak-" + safeName(run.id) + ".patch");
    } else el.dlPatch.removeAttribute("href");

    if (running) announce("Run in progress" + (run.stage ? ": " + run.stage : ""));
    else announce(STATUS_TEXT[run.status] + ": " + MODES[run.mode] + (v ? ". " + v[1] : ""));
    // A run started from this tab that just finished: bring its verdict into view.
    var finishedHere = !running && state.startedHere === run.id && state.lastStatus === "running";
    state.lastStatus = run.status;
    syncButtons();
    if (finishedHere) {
      state.startedHere = null;
      reveal(v ? el.verdict : el.run);
    }
  }

  function reveal(target) {
    target.focus({ preventScroll: true });
    var rect = target.getBoundingClientRect();
    if (rect.top < 0 || rect.bottom > window.innerHeight) {
      target.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "center" });
    }
  }

  function safeName(id) { return id.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 40) || "run"; }

  function setRunError(title, body, retry) {
    if (!title) {
      el.errorBox.hidden = true;
      return;
    }
    el.errorBox.hidden = false;
    el.errorTitle.textContent = title;
    el.errorBody.textContent = body || "";
    el.retry.hidden = !retry;
  }

  function isRunning() { return !!(state.run && state.run.status === "running"); }

  function syncButtons() {
    var blocked = !state.loaded || state.posting || isRunning();
    el.runLocal.disabled = blocked;
    el.runRegression.disabled = blocked;
    el.liveOpen.disabled = blocked || !state.liveAvailable;
    el.liveOff.hidden = !state.loaded || state.liveAvailable;
    el.runLive.disabled = blocked || !state.liveAvailable || !el.liveAck.checked;
    el.reset.disabled = isRunning();
    el.runLocal.setAttribute("aria-busy", state.posting || isRunning() ? "true" : "false");
    if (!state.liveAvailable && !el.livePanel.hidden) closeLive();
  }

  /* ---------- Polling ---------- */

  function stopPolling() {
    if (state.pollTimer) window.clearTimeout(state.pollTimer);
    state.pollTimer = null;
    state.pollingId = null;
  }

  function schedulePoll() {
    if (state.pollTimer) window.clearTimeout(state.pollTimer);
    var delay = POLL_MS * Math.min(1 + state.pollFails, 5);
    state.pollTimer = window.setTimeout(poll, delay);
  }

  function startPolling(id) {
    state.pollingId = id;
    state.pollFails = 0;
    schedulePoll();
  }

  function poll() {
    state.pollTimer = null;
    var wanted = state.pollingId;
    if (!wanted) return;
    api("GET", "/api/demo/" + encodeURIComponent(wanted)).then(function (data) {
      if (state.pollingId !== wanted) return;
      state.pollFails = 0;
      applyServerState({ live_available: state.liveAvailable, run: data }, wanted);
    }, function (err) {
      if (state.pollingId !== wanted) return;
      state.pollFails += 1;
      if (state.pollFails >= POLL_MAX_FAILS) {
        stopPolling();
        setRunError("Lost contact with the server", err.message + " The run may still be going; its last known state is shown.", true);
        syncButtons();
        return;
      }
      schedulePoll();
    });
  }

  function applyServerState(data, expectedId) {
    state.liveAvailable = data.live_available === true;
    var run = normalizeRun(data.run);
    if (expectedId && run && run.id !== expectedId) {
      // Another run replaced ours (another tab or user). Show the newer one honestly.
      announce("A newer run started on this server.");
    }
    if (expectedId && !run) {
      stopPolling();
      state.run = null;
      renderRun();
      setRunError("The run is no longer available", "The server did not return run " + expectedId + ". Start a new run.", false);
      return;
    }
    state.run = run;
    renderRun();
    if (run && run.status === "running") {
      if (state.pollingId !== run.id) startPolling(run.id);
      else schedulePoll();
    } else {
      stopPolling();
    }
  }

  /* ---------- Actions ---------- */

  function start(mode) {
    if (state.posting || isRunning()) return;
    var body = mode === "live" ? { mode: "live", confirm: true } : { mode: mode };
    state.posting = true;
    setRunError(null);
    syncButtons();
    el.loadState.textContent = mode === "live" ? "Starting billed live run…" : "Starting run…";
    el.loadState.hidden = false;
    api("POST", "/api/demo", body).then(function (data) {
      state.posting = false;
      el.loadState.hidden = true;
      var run = normalizeRun(data);
      if (!run) throw new Error("The server accepted the run but returned no run id.");
      state.run = run;
      state.startedHere = run.id;
      state.lastStatus = "running";
      if (mode === "live") closeLive();
      renderRun();
      if (run.status === "running") { focusProgress(); startPolling(run.id); }
    }).catch(function (err) {
      state.posting = false;
      el.loadState.hidden = true;
      setRunError(err.status === 409 ? "A run is already in progress" : "Could not start the run", err.message, false);
      syncButtons();
      if (err.status === 409) refresh();
      reveal(el.run);
    });
  }

  /* The progress strip sits above the workspace, so the run is visible where it started. */
  function focusProgress() {
    el.progress.focus({ preventScroll: true });
    var rect = el.progress.getBoundingClientRect();
    if (rect.top < 0 || rect.bottom > window.innerHeight) {
      el.progress.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    }
  }

  function refresh() {
    el.refresh.disabled = true;
    return api("GET", "/api/demo").then(function (data) {
      el.refresh.disabled = false;
      state.pollFails = 0;
      setRunError(null);
      applyServerState(data, null);
    }, function (err) {
      el.refresh.disabled = false;
      setRunError("Could not refresh", err.message, true);
    });
  }

  function reset() {
    if (isRunning()) return;
    stopPolling();
    state.run = null;
    renderRun();
    el.runLocal.focus();
    window.scrollTo({ top: 0, behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  }

  function openLive() {
    if (!state.liveAvailable) return;
    el.livePanel.hidden = false;
    el.liveOpen.setAttribute("aria-expanded", "true");
    el.liveAck.checked = false;
    syncButtons();
    el.liveAck.focus();
  }

  function closeLive() {
    el.livePanel.hidden = true;
    el.liveOpen.setAttribute("aria-expanded", "false");
    el.liveAck.checked = false;
    el.runLive.disabled = true;
  }

  /* ---------- Boot ---------- */

  function load() {
    el.loadState.hidden = false;
    el.loadState.textContent = "Checking the demo service…";
    el.loadState.removeAttribute("data-error");
    api("GET", "/api/demo").then(function (data) {
      state.loaded = true;
      el.loadState.hidden = true;
      var source = str(data.source);
      if (source) renderSource(source);
      else {
        clear(el.code);
        el.code.removeAttribute("aria-busy");
        el.codeFoot.textContent = "The server returned no demo source.";
      }
      applyServerState(data, null);
    }, function (err) {
      el.loadState.textContent = "Demo unavailable: " + err.message + " ";
      el.loadState.setAttribute("data-error", "true");
      var again = node("button", "linkish", "Try again");
      again.type = "button";
      again.addEventListener("click", load);
      el.loadState.appendChild(again);
      el.codeFoot.textContent = "Source not loaded.";
      syncButtons();
    });
  }

  function init() {
    [
      "run-local", "run-regression", "live-open", "live-off", "live-panel", "live-ack", "run-live", "live-cancel",
      "load-state", "code", "code-foot", "file-flag", "code-toggle", "code-toggle-text", "issue-loc", "progress",
      "results-empty", "results-sub", "run", "run-title", "run-sub", "run-status",
      "run-elapsed", "steps", "stage-line", "stage-text", "verdict", "verdict-title", "verdict-body", "error-box",
      "error-title", "error-body", "retry", "results", "tests-body", "tests-summary", "diff", "diff-empty",
      "diff-summary", "review-card", "review-title", "facts", "review-text", "run-foot", "dl-proof", "dl-patch",
      "refresh", "reset", "announcer"
    ].forEach(function (id) {
      el[id.replace(/-([a-z])/g, function (_, c) { return c.toUpperCase(); })] = $(id);
    });

    el.codeToggle.addEventListener("click", function () {
      setCollapsed(el.code.getAttribute("data-collapsed") !== "true");
    });
    el.runLocal.addEventListener("click", function () { start("local"); });
    el.runRegression.addEventListener("click", function () { start("regression"); });
    el.liveOpen.addEventListener("click", function () {
      if (el.livePanel.hidden) openLive(); else closeLive();
    });
    el.liveCancel.addEventListener("click", function () { closeLive(); el.liveOpen.focus(); });
    el.liveAck.addEventListener("change", syncButtons);
    document.addEventListener("keydown", function (e) {
      if (e.key !== "Escape" || el.livePanel.hidden) return;
      e.preventDefault();
      closeLive();
      el.liveOpen.focus();
    });
    el.runLive.addEventListener("click", function () {
      if (!el.liveAck.checked || !state.liveAvailable) return;
      start("live");
    });
    el.refresh.addEventListener("click", refresh);
    el.reset.addEventListener("click", reset);
    el.retry.addEventListener("click", function () {
      setRunError(null);
      refresh();
    });
    document.addEventListener("visibilitychange", function () {
      if (!document.hidden && state.pollingId && !state.pollTimer) schedulePoll();
    });

    renderRun();
    load();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
