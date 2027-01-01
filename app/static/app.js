/* Email Analyzer web interface.
 * Everything that comes from an email (subjects, senders, previews, terms) is inserted with
 * textContent only, never as HTML, so a hostile email cannot run script in this page. */
(() => {
  "use strict";

  // ---------- tiny DOM helper ----------
  function h(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }
  const $ = (selector) => document.querySelector(selector);

  // ---------- state ----------
  const state = {
    me: null, booting: true, view: "inbox", limit: 25, folder: "inbox",
    messages: [], inboxLoaded: false, inboxLoading: false, loadToken: 0, progress: null,
    selectedId: null, detail: null, detailLoading: false, reportInfo: null,
    stats: null, queue: [], queueFilter: "open", selectedReport: null,
    calib: { status: null, queue: [], loading: false, result: null, effect: null, effectLoading: false },
  };

  // ---------- wording ----------
  const SENDER_FLAGS = {
    display_name_spoof: "The sender name does not match the sending domain",
    freemail_claims_company: "A free email address claims to be a company or role",
    reply_to_mismatch: "Replies would go to a different domain",
    return_path_mismatch: "The return path domain differs from the sender",
    spf_fail: "The sender failed the SPF check",
    dkim_fail: "The sender failed the DKIM check",
    dmarc_fail: "The sender failed the DMARC check",
    missing_from: "The email has no sender address",
  };
  const LINK_FLAGS = {
    href_mismatch: "Shows one address but goes to another",
    ip_host: "Points to a raw IP address",
    userinfo_in_url: "Hides its real destination after an @ sign",
    punycode: "Uses look-alike characters in the domain",
    shortener: "Uses a URL shortener",
    suspicious_tld: "Unusual domain ending",
    many_subdomains: "Unusually long domain",
    long_url: "Very long address",
    insecure_http: "Not encrypted (http)",
    malformed_url: "Address could not be read",
  };
  const LANGUAGE_FLAGS = {
    urgency: "Pressures you to act quickly",
    credential_request: "Asks for login or identity details",
    payment_request: "Asks for a payment or bank details",
    gift_card: "Mentions gift cards",
    generic_greeting: "Uses a generic greeting",
    excessive_caps: "Excessive capital letters",
    excessive_punctuation: "Excessive punctuation",
  };
  const STATUS_TEXT = {
    new: "New", in_review: "In review", confirmed: "Confirmed", corrected: "Corrected", closed: "Closed",
  };
  const LABEL_TEXT = { legitimate: "Legitimate", phishing: "Phishing", spam: "Spam" };

  // ---------- verdict display: uncertain results never show the raw label ----------
  function verdictOf(analysis) {
    if (!analysis) return { text: "Not analyzed", cls: "badge-unknown", headline: "Could not analyze this email" };
    if (analysis.uncertain) return { text: "Needs review", cls: "badge-review", headline: "Needs review" };
    if (analysis.label === "phishing") return { text: "Likely phishing", cls: "badge-phishing", headline: "Likely phishing" };
    if (analysis.label === "spam") return { text: "Looks like spam", cls: "badge-spam", headline: "Looks like spam" };
    return { text: "No strong signs", cls: "badge-ok", headline: "No strong signs of phishing" };
  }

  function progressPercent() {
    const p = state.progress;
    return p && p.total ? Math.min(100, Math.floor((p.done / p.total) * 100)) : 0;
  }

  function progressBar(percent, label) {
    const fill = h("span"); fill.style.width = `${percent}%`;
    return h("div", { class: "progress-row" },
      h("div", { class: "progress", role: "progressbar", "aria-label": label, "aria-valuemin": "0", "aria-valuemax": "100",
        "aria-valuenow": String(percent) }, fill),
      h("strong", { class: "progress-pct", text: `${percent}%` }));
  }

  function loadingBar(label) {
    return h("div", { class: "loading", role: "progressbar", "aria-label": label, "aria-busy": "true" }, h("span"));
  }

  // Two plain-language lines written by the server (what it looks like, and why).
  function explanationLines(analysis) {
    if (!analysis) return [h("div", { text: "This email could not be analyzed." })];
    const e = analysis.explanation;
    if (e) return [h("div", { text: e.line1 }), h("div", { text: e.line2 })];
    return [h("div", { text: analysis.summary })];
  }

  function when(iso) {
    const date = new Date(iso);
    return Number.isNaN(date.getTime()) ? String(iso || "") : date.toLocaleString();
  }
  function percent(value) { return `${Math.round((Number(value) || 0) * 100)}%`; }
  function shortSender(from) {
    const match = /^"?([^"<]*?)"?\s*<([^>]*)>$/.exec(from || "");
    return match ? (match[1].trim() || match[2]) : (from || "");
  }

  // ---------- network ----------
  class ApiError extends Error {
    constructor(status, detail, retryAfter) {
      super(detail || `Request failed (${status})`);
      this.status = status; this.retryAfter = retryAfter;
    }
  }
  async function api(path, options = {}) {
    const init = { credentials: "same-origin", headers: { Accept: "application/json" }, ...options };
    if (options.json !== undefined) {
      init.method = init.method || "POST";
      init.headers = { ...init.headers, "Content-Type": "application/json" };
      init.body = JSON.stringify(options.json);
      delete init.json;
    }
    const response = await fetch(path, init);
    if (!response.ok) {
      let detail = "";
      try { const body = await response.json(); detail = typeof body.detail === "string" ? body.detail : ""; } catch (_) { /* no body */ }
      throw new ApiError(response.status, detail, response.headers.get("Retry-After"));
    }
    return response.json();
  }

  let statusTimer = null;
  function say(message, isError = false) {
    const box = $("#status");
    box.textContent = message;
    box.className = isError ? "status error" : "status";
    clearTimeout(statusTimer);
    if (message) statusTimer = setTimeout(() => { box.textContent = ""; }, isError ? 8000 : 4000);
  }
  function explain(error) {
    if (error.status === 429) return `Microsoft is limiting requests. Try again in ${error.retryAfter || "a few"} seconds.`;
    return error.message || "Something went wrong.";
  }
  function signedOut() { state.me = null; state.messages = []; state.inboxLoaded = false; render(); }
  function handle(error) {
    if (error.status === 401) { signedOut(); say("Please sign in again.", true); return; }
    say(explain(error), true);
  }

  // ---------- header ----------
  function renderNav() {
    const nav = $("#nav");
    nav.replaceChildren();
    if (!state.me) return;
    nav.append(h("span", { class: "chip-account", text: `${state.me.name || state.me.username} (${state.me.account_type})` }));
    nav.append(h("button", { class: "btn", type: "button", "aria-current": state.view === "inbox" ? "page" : null,
      text: "Inbox", onclick: () => { state.view = "inbox"; render(); loadInbox(false); } }));
    nav.append(h("button", { class: "btn", type: "button", "aria-current": state.view === "calibrate" ? "page" : null,
      text: "Calibrate", onclick: () => { state.view = "calibrate"; loadCalibStatus(); render(); } }));
    if (state.me.is_reviewer) {
      nav.append(h("button", { class: "btn", type: "button", "aria-current": state.view === "review" ? "page" : null,
        text: "Review", onclick: () => { state.view = "review"; loadReview(); render(); } }));
    }
    nav.append(h("button", { class: "btn", type: "button", text: "Sign out", onclick: signOut }));
  }

  // ---------- signed-out ----------
  function renderSignedOut() {
    return h("section", { class: "card hero" },
      h("h1", { text: "Check your email for phishing" }),
      h("p", { text: "Sign in with Microsoft and Email Analyzer reads your latest Outlook messages, explains what looks suspicious, and flags anything that needs a second look." }),
      h("p", { class: "small", text: "Read-only access. Nothing is moved, deleted or sent, and your mail is not stored." }),
      h("p", {}, h("a", { class: "btn primary", href: "/auth/login", text: "Sign in with Microsoft" })));
  }

  // ---------- inbox ----------
  function renderInbox() {
    const toolbar = h("div", { class: "toolbar" },
      h("button", { class: "btn", type: "button", text: state.inboxLoading ? "Loading…" : "Refresh",
        disabled: state.inboxLoading, onclick: () => loadInbox(true) }),
      h("label", { class: "small muted" }, "Show ",
        h("select", { "aria-label": "Number of messages", onchange: (e) => { state.limit = Number(e.target.value); loadInbox(true); } },
          [10, 25, 50].map((n) => h("option", { value: n, selected: n === state.limit ? true : null, text: String(n) }))),
        " newest"),
      h("label", { class: "small muted" }, "Folder ",
        h("select", { "aria-label": "Folder", onchange: (e) => { state.folder = e.target.value; state.selectedId = null; state.detail = null; loadInbox(true); } },
          [["inbox", "Inbox"], ["junk", "Junk"]].map(([value, text]) =>
            h("option", { value, selected: value === state.folder ? true : null, text })))),
      h("span", { class: "small muted", text: "Verdicts are decision support, not a guarantee." }));

    const list = h("div", { class: "card list", role: "list", "aria-label": "Messages" });
    if (state.inboxLoading && !state.messages.length) list.append(h("div", { class: "empty", text: "Reading your inbox…" }));
    else if (!state.messages.length) list.append(h("div", { class: "empty", text: `No messages found in your ${state.folder === "junk" ? "Junk folder" : "Inbox"}.` }));
    for (const message of state.messages) {
      const verdict = verdictOf(message.analysis);
      list.append(h("button", { class: "item", type: "button", role: "listitem",
        "aria-current": message.id === state.selectedId ? "true" : null, onclick: () => selectMessage(message.id) },
        h("div", { class: "item-top" },
          h("div", { class: "item-subject", text: message.subject || "(no subject)" })),
        h("div", { class: "item-from", text: shortSender(message.from) }),
        message.analysis && message.analysis.explanation
          ? h("div", { class: "item-explain" }, h("div", { text: message.analysis.explanation.line1 }),
              h("div", { class: "muted", text: message.analysis.explanation.line2 }))
          : h("div", { class: "item-preview", text: message.preview || "" }),
        h("div", { class: "item-meta" },
          h("span", { class: "small muted", text: when(message.received) }),
          h("span", { class: `badge ${verdict.cls}`, text: verdict.text }))));
    }
    const percent = progressPercent();
    const loading = state.inboxLoading ? h("div", { class: "card loading-card" }, progressBar(percent, "Loading your emails"),
      h("div", { class: "small muted", text: state.progress && state.progress.finished !== undefined
        ? `Done. ${state.progress.finished} emails checked (100%)`
        : state.progress && state.progress.done
        ? `Checked ${state.progress.done} of ${state.progress.total} emails (${percent}%)`
        : "Connecting to Outlook and checking your first emails…" })) : null;
    return h("div", {}, renderCalibBanner(), toolbar, loading, h("div", { class: "layout" }, list, renderDetail()));
  }

  function renderCalibBanner() {
    const status = state.calib.status;
    if (!status || !status.model_loaded || status.using === "user") return null;
    const org = status.using === "org";
    return h("div", { class: `banner ${org ? "banner-info" : "banner-warn"}`, role: "note" },
      h("span", { text: org
        ? "You are using your organization's default calibration. Calibrate on your own mail for more accurate results."
        : "Your results are not calibrated yet. The model was trained on other people's mail, so it may mark normal emails as spam or suspicious. Calibrating takes about two minutes." }),
      h("button", { class: "btn", type: "button", text: "Calibrate",
        onclick: () => { state.view = "calibrate"; loadCalibStatus(); render(); } }));
  }

  function chipsFrom(flags, dictionary) {
    return (flags || []).map((flag) => h("li", { text: dictionary[flag] || flag }));
  }
  function authTag(name, value) {
    const cls = value === "pass" ? "tag pass" : (value === "fail" || value === "softfail") ? "tag fail" : "tag";
    return h("span", { class: cls, text: `${name}: ${value || "not reported"}` });
  }

  function renderDetail() {
    const box = h("section", { class: "card detail", "aria-live": "polite" });
    const summary = state.messages.find((m) => m.id === state.selectedId);
    if (!summary) {
      box.append(h("div", { class: "empty", text: "Select a message to see why it was flagged." }));
      return box;
    }
    const detail = state.detail && state.detail.id === state.selectedId ? state.detail : null;
    const analysis = (detail || summary).analysis;
    const verdict = verdictOf(analysis);

    box.append(h("h2", { text: summary.subject || "(no subject)" }),
      h("div", { class: "muted small", text: `From ${summary.from} · ${when(summary.received)}` }));

    box.append(h("div", { class: `verdict ${verdict.cls}` },
      h("strong", { text: verdict.headline }), explanationLines(analysis)));

    if (analysis && analysis.probabilities) {
      const bars = h("div", { class: "bars", "aria-label": "Model confidence" });
      for (const label of ["legitimate", "phishing", "spam"]) {
        const fill = h("span");
        fill.style.width = percent(analysis.probabilities[label]);
        bars.append(h("div", { class: "bar-row" }, h("span", { text: LABEL_TEXT[label] }),
          h("div", { class: "bar" }, fill), h("span", { text: percent(analysis.probabilities[label]) })));
      }
      box.append(bars);
    }

    box.append(renderBody(detail));
    if (state.detailLoading && !detail) box.append(loadingBar("Loading the evidence"), h("div", { class: "muted small", text: "Loading the evidence…" }));
    if (detail) box.append(renderPanels(detail.analysis));
    box.append(renderReport(summary));
    return box;
  }

  function renderBody(detail) {
    const wrap = h("div", { class: "message" }, h("h3", { text: "Message" }));
    if (!detail) {
      wrap.append(h("div", { class: "small muted", text: state.detailLoading ? "Loading the message…" : "The message could not be loaded." }));
      return wrap;
    }
    wrap.append(h("div", { class: "message-body", tabindex: "0", role: "region", "aria-label": "Message text",
      text: detail.body || "(This email has no text content.)" }));
    const notes = ["Shown as plain text. Links are defanged (hxxp) so they cannot be clicked."];
    if (detail.body_truncated) notes.push("Only the first 20,000 characters are shown.");
    wrap.append(h("div", { class: "small muted", text: notes.join(" ") }));
    return wrap;
  }

  function renderPanels(analysis) {
    const sender = analysis.sender || {};
    const senderPanel = h("div", { class: "panel" }, h("h3", { text: "Sender" }),
      h("dl", { class: "kv" },
        h("dt", { text: "From" }), h("dd", { text: `${sender.from_name || ""} ${sender.from_address ? `<${sender.from_address}>` : ""}`.trim() || "unknown" }),
        sender.reply_to ? [h("dt", { text: "Reply-To" }), h("dd", { text: sender.reply_to })] : null),
      h("div", {}, authTag("SPF", sender.spf), authTag("DKIM", sender.dkim), authTag("DMARC", sender.dmarc)),
      sender.flags && sender.flags.length ? h("ul", {}, chipsFrom(sender.flags, SENDER_FLAGS))
        : h("div", { class: "small muted", text: "No sender warnings." }),
      h("div", { class: "small muted", text: "A passing check shows the sender is who they claim to be, not that the email is safe." }));

    const links = analysis.links || [];
    const linkPanel = h("div", { class: "panel" }, h("h3", { text: `Links (${links.length})` }));
    if (!links.length) linkPanel.append(h("div", { class: "small muted", text: "No links found." }));
    for (const link of links.slice(0, 12)) {
      linkPanel.append(h("div", { class: "link-row" },
        h("div", { class: "mono", text: link.url }),
        link.flags.length ? h("ul", {}, chipsFrom(link.flags, LINK_FLAGS)) : h("span", { class: "small muted", text: "No warnings" })));
    }
    if (links.length > 12) linkPanel.append(h("div", { class: "small muted", text: `…and ${links.length - 12} more` }));
    linkPanel.append(h("div", { class: "small muted", text: "Links are shown defanged and are never opened." }));

    const language = analysis.language || { flags: [], matches: {} };
    const languagePanel = h("div", { class: "panel" }, h("h3", { text: "Language" }));
    if (language.flags.length) {
      languagePanel.append(h("ul", {}, chipsFrom(language.flags, LANGUAGE_FLAGS)));
      const phrases = Object.values(language.matches || {}).flat().slice(0, 8);
      if (phrases.length) languagePanel.append(h("div", {}, phrases.map((p) => h("span", { class: "tag", text: p }))));
    } else languagePanel.append(h("div", { class: "small muted", text: "No pressure or request wording found." }));

    const panels = [senderPanel, linkPanel, languagePanel];
    const terms = analysis.model_terms || [];
    if (terms.length || analysis.model_version) {
      panels.push(h("div", { class: "panel" }, h("h3", { text: "Model" }),
        h("div", { class: "small muted", text: `Version ${analysis.model_version}` }),
        terms.length ? h("div", {}, h("div", { class: "small", text: "Words that influenced the verdict:" }),
          terms.map((t) => h("span", { class: "tag", text: t.term }))) : null,
        (analysis.review_reasons || []).length ? h("div", { class: "small muted", text: `Sent to review because: ${analysis.review_reasons.join(", ").replaceAll("_", " ")}` }) : null));
    }
    if ((analysis.attachments || []).length) {
      panels.push(h("div", { class: "panel" }, h("h3", { text: "Attachments" }),
        h("ul", {}, analysis.attachments.map((a) => h("li", { text: `${a.filename} (${a.size} bytes)` }))),
        h("div", { class: "small muted", text: "Contents are never opened." })));
    }
    return h("div", { class: "panels" }, panels);
  }

  function renderReport(summary) {
    const info = state.reportInfo && state.reportInfo.id === summary.id ? state.reportInfo : null;
    const wrap = h("div", { class: "actions" });
    if (info && info.done) {
      wrap.append(h("div", { class: "badge badge-ok", text: info.already ? "Already reported" : "Sent to security reviewers" }),
        h("div", { class: "small muted", text: `Reference ${info.reportId.slice(0, 8)}. You will not be asked again for this email.` }));
      return wrap;
    }
    const note = h("textarea", { id: "report-note", maxlength: "500", "aria-label": "Optional note for the reviewer",
      placeholder: "Optional note for the reviewer (max 500 characters)" });
    wrap.append(note,
      h("div", { class: "small muted", text: "Reporting shares a redacted record with reviewers: masked sender address, link hosts, the evidence above and a short redacted snippet. Not the full email." }),
      h("div", { class: "row" }, h("button", { class: "btn primary", type: "button", id: "report-button",
        text: "Report to security", onclick: () => sendReport(summary.id, note.value) })));
    return wrap;
  }

  // ---------- review ----------
  function statCard(value, label) { return h("div", { class: "card stat" }, h("b", { text: String(value ?? 0) }), h("span", { text: label })); }

  function renderReview() {
    const stats = state.stats;
    const cards = h("div", { class: "stats" });
    if (stats) {
      cards.append(statCard(stats.open, "Open"), statCard(stats.reviewed, "Reviewed"),
        statCard(stats.false_positives, "False positives"), statCard(stats.false_negatives, "False negatives"),
        statCard(stats.class_confusions, "Phishing/spam mix-ups"));
    }
    const filter = h("select", { "aria-label": "Show reports", onchange: (e) => { state.queueFilter = e.target.value; loadReview(); } },
      [["open", "Open"], ["reviewed", "Reviewed"], ["all", "All"]].map(([value, text]) =>
        h("option", { value, selected: value === state.queueFilter ? true : null, text })));
    const toolbar = h("div", { class: "toolbar" }, h("label", { class: "small muted" }, "Show ", filter),
      h("a", { class: "btn", href: "/export/incidents.csv", text: "Export incidents (CSV)" }),
      h("a", { class: "btn", href: "/export/feedback.csv", text: "Export corrections (CSV)" }));

    const list = h("div", { class: "card list", role: "list", "aria-label": "Reports" });
    if (!state.queue.length) list.append(h("div", { class: "empty", text: "Nothing here. Reports appear when users share an email." }));
    for (const item of state.queue) {
      list.append(h("button", { class: "item", type: "button", role: "listitem",
        "aria-current": item.id === (state.selectedReport && state.selectedReport.id) ? "true" : null,
        onclick: () => selectReport(item.id) },
        h("div", { class: "item-subject", text: item.subject || "(no subject)" }),
        h("div", { class: "item-from", text: item.sender_domain || "unknown sender" }),
        h("div", { class: "item-meta" }, h("span", { class: "small muted", text: when(item.created_at) }),
          h("span", { class: `badge ${item.status === "new" ? "badge-review" : "badge-unknown"}`, text: STATUS_TEXT[item.status] || item.status }))));
    }
    return h("div", {}, cards, toolbar, h("div", { class: "layout" }, list, renderReportDetail()));
  }

  function renderReportDetail() {
    const box = h("section", { class: "card detail" });
    const report = state.selectedReport;
    if (!report) { box.append(h("div", { class: "empty", text: "Select a report to review it." })); return box; }
    const rec = report.record || {};
    const verdict = rec.verdict || {};
    const verdictView = verdictOf({ uncertain: verdict.uncertain, label: verdict.label });
    const sender = rec.sender || {};

    box.append(h("h2", { text: rec.subject || "(no subject)" }),
      h("div", { class: "muted small", text: `${STATUS_TEXT[report.status] || report.status} · reported ${when(report.created_at)}` }),
      h("div", { class: `verdict ${verdictView.cls}` }, h("strong", { text: `App verdict: ${verdictView.headline}` }),
        h("div", { text: `Model guess: ${LABEL_TEXT[verdict.label] || verdict.label}${report.final_label ? ` · Reviewer decision: ${LABEL_TEXT[report.final_label]}` : ""}` })),
      h("div", { class: "panels" },
        h("div", { class: "panel" }, h("h3", { text: "Sender" }),
          h("dl", { class: "kv" }, h("dt", { text: "Name" }), h("dd", { text: sender.name || "" }),
            h("dt", { text: "Address" }), h("dd", { text: sender.address_masked || "" }),
            sender.reply_to_domain ? [h("dt", { text: "Reply-To" }), h("dd", { text: sender.reply_to_domain })] : null),
          h("div", {}, authTag("SPF", sender.spf), authTag("DKIM", sender.dkim), authTag("DMARC", sender.dmarc)),
          (sender.flags || []).length ? h("ul", {}, chipsFrom(sender.flags, SENDER_FLAGS)) : null),
        h("div", { class: "panel" }, h("h3", { text: "Links" }),
          (rec.links || []).length ? (rec.links || []).slice(0, 12).map((l) => h("div", { class: "link-row" },
            h("div", { class: "mono", text: l.host }), l.flags.length ? h("ul", {}, chipsFrom(l.flags, LINK_FLAGS)) : null))
            : h("div", { class: "small muted", text: "No links." })),
        h("div", { class: "panel" }, h("h3", { text: "Language and snippet" }),
          (rec.language && rec.language.flags || []).length ? h("ul", {}, chipsFrom(rec.language.flags, LANGUAGE_FLAGS)) : null,
          h("div", { class: "small", text: rec.snippet || "" }),
          rec.user_note ? h("div", { class: "small" }, h("b", { text: "Reporter note: " }), rec.user_note) : null)));

    if (report.review_note) box.append(h("p", { class: "small" }, h("b", { text: "Reviewer note: " }), report.review_note));
    box.append(renderActions(report));
    box.append(h("details", {}, h("summary", { class: "small muted", text: "History" }),
      h("ul", { class: "history" }, (report.history || []).map((entry) =>
        h("li", { text: `${when(entry.ts)} · ${entry.actor} · ${entry.action.replaceAll("_", " ")}` })))));
    return box;
  }

  function renderActions(report) {
    const wrap = h("div", { class: "actions" });
    if (report.status === "new") {
      wrap.append(h("button", { class: "btn primary", type: "button", text: "Claim this report", onclick: () => claim(report.id) }));
    } else if (report.status === "in_review") {
      const decision = h("select", { id: "decision", "aria-label": "Decision",
        onchange: (e) => { finalLabel.hidden = e.target.value !== "correct"; } },
        h("option", { value: "confirm", text: `Confirm the model's guess (${LABEL_TEXT[(report.record.verdict || {}).label] || "?"})` }),
        h("option", { value: "correct", text: "Correct it to…" }));
      const finalLabel = h("select", { id: "final-label", "aria-label": "Correct label", hidden: true },
        ["legitimate", "phishing", "spam"].map((l) => h("option", { value: l, text: LABEL_TEXT[l] })));
      const note = h("textarea", { id: "review-note", maxlength: "500", "aria-label": "Note",
        placeholder: "Note (required when changing a phishing or spam verdict to legitimate)" });
      wrap.append(h("div", { class: "form" }, decision, finalLabel, note,
        h("div", { class: "row" }, h("button", { class: "btn primary", type: "button", text: "Save decision",
          onclick: () => resolve(report.id, decision.value, finalLabel.value, note.value) }))));
    } else if (report.status === "confirmed" || report.status === "corrected") {
      wrap.append(h("button", { class: "btn", type: "button", text: "Close report", onclick: () => closeReport(report.id) }));
    }
    return wrap;
  }

  // ---------- actions ----------
  async function loadMe() {
    render();
    try { state.me = await api("/auth/me"); } catch (error) { state.me = null; if (error.status !== 401) say(explain(error), true); }
    state.booting = false;
    render();
    if (state.me) { loadInbox(false); loadCalibStatus(); }
  }

  const BATCH = 5; // emails per request, so the progress bar reflects real work

  async function loadInbox(force) {
    if (!force && (state.inboxLoading || state.inboxLoaded)) return;
    const token = ++state.loadToken; // a newer load (for example another folder) replaces this one
    const total = state.limit, folder = state.folder;
    state.inboxLoading = true; state.progress = { done: 0, total }; render();
    const fresh = [];
    try {
      for (let offset = 0; offset < total; offset += BATCH) {
        const size = Math.min(BATCH, total - offset);
        const data = await api(`/mail/messages?limit=${size}&offset=${offset}&folder=${folder}`);
        if (token !== state.loadToken) return;
        fresh.push(...data.messages);
        state.messages = fresh.slice(); state.progress.done = Math.min(total, fresh.length);
        render();
        if (data.messages.length < size) break; // reached the end of the folder
      }
      state.inboxLoaded = true;
      // Show 100% for a moment so the finish is visible, even when the folder held fewer than we asked for.
      state.progress = { done: total, total, finished: fresh.length };
      render();
      await new Promise((resolve) => setTimeout(resolve, 600));
    } catch (error) {
      if (token !== state.loadToken) return;
      handle(error);
    }
    if (token !== state.loadToken) return;
    if (!state.messages.some((m) => m.id === state.selectedId)) { state.selectedId = null; state.detail = null; }
    state.inboxLoading = false; render();
  }

  async function selectMessage(id) {
    state.selectedId = id; state.detail = null; state.detailLoading = true; render();
    try { const detail = await api(`/mail/messages/${encodeURIComponent(id)}`); if (state.selectedId === id) state.detail = detail; }
    catch (error) { handle(error); }
    state.detailLoading = false; render();
  }

  async function sendReport(id, note) {
    const button = $("#report-button"); if (button) button.disabled = true;
    try {
      const data = await api(`/mail/messages/${encodeURIComponent(id)}/report`, { json: { note: note || "" } });
      state.reportInfo = { id, done: true, already: data.already_reported, reportId: data.report_id };
      say("Report sent to reviewers.");
    } catch (error) { handle(error); }
    render();
  }

  async function loadReview() {
    const statuses = { open: ["new", "in_review"], reviewed: ["confirmed", "corrected", "closed"],
      all: ["new", "in_review", "confirmed", "corrected", "closed"] }[state.queueFilter];
    try {
      const [stats, queue] = await Promise.all([api("/review/stats"),
        api(`/review/queue?${statuses.map((s) => `status=${s}`).join("&")}`)]);
      state.stats = stats; state.queue = queue.items;
      if (state.selectedReport && !state.queue.some((r) => r.id === state.selectedReport.id)) state.selectedReport = null;
    } catch (error) { handle(error); }
    render();
  }

  async function selectReport(id) {
    try { state.selectedReport = await api(`/review/${encodeURIComponent(id)}`); } catch (error) { handle(error); }
    render();
  }
  async function reviewAction(id, path, json, done) {
    try {
      state.selectedReport = await api(`/review/${encodeURIComponent(id)}/${path}`, json ? { json } : { method: "POST" });
      say(done); await loadReview(); await selectReport(id);
    } catch (error) { handle(error); }
  }
  const claim = (id) => reviewAction(id, "claim", null, "Report claimed.");
  const resolve = (id, decision, finalLabel, note) =>
    reviewAction(id, "resolve", { decision, final_label: decision === "correct" ? finalLabel : null, note }, "Decision saved.");
  const closeReport = (id) => reviewAction(id, "close", null, "Report closed.");

  async function signOut() {
    try { await api("/auth/logout", { method: "POST" }); } catch (_) { /* already signed out */ }
    state.view = "inbox"; state.selectedId = null; state.detail = null; state.selectedReport = null; signedOut();
  }

  // ---------- calibrate: the user labels a sample of their own mail ----------
  function renderCalibrate() {
    const calib = state.calib;
    const status = calib.status;
    const wrap = h("div", { class: "calib" });

    wrap.append(h("section", { class: "card" },
      h("h2", { text: "Teach the app what normal mail looks like for you" }),
      h("p", { text: "The model was trained on other people's mail, so it can misjudge yours. Label about 30 of your recent emails and the app adjusts its scores to your inbox." }),
      h("p", { class: "small muted", text: "Only the model's three scores, your label and a scrambled reference are stored. Never the text, subject or addresses of your email. Only you can see or remove this." })));

    if (!status) { wrap.append(h("div", { class: "empty", text: "Loading…" })); return wrap; }
    if (!status.model_loaded) {
      wrap.append(h("section", { class: "card" }, h("p", { text: "No trained model is loaded on the server, so there is nothing to calibrate yet." })));
      return wrap;
    }

    const share = Math.min(100, Math.round((status.labeled / status.min_labels) * 100));
    const fill = h("span"); fill.style.width = `${share}%`;
    const counts = status.class_counts || {};
    const state_text = status.active ? `Active, fitted on ${status.fitted_examples} emails`
      : status.outdated ? "Out of date: the model changed, so label again" : "Not active yet";
    wrap.append(h("section", { class: "card" },
      h("div", { class: "row" }, h("strong", { text: `${status.labeled} labeled` }),
        h("span", { class: `badge ${status.active ? "badge-ok" : "badge-unknown"}`, text: state_text })),
      h("div", { class: "bar", "aria-label": "Progress towards the minimum" }, fill),
      h("div", { class: "small muted", text: `Normal ${counts.legitimate || 0} · Spam ${counts.spam || 0} · Phishing ${counts.phishing || 0}. At least ${status.min_labels} emails and two different kinds are needed.${status.stale_labels ? ` ${status.stale_labels} older labels no longer apply.` : ""}` }),
      h("div", { class: "small muted", text: `Current model: ${status.model_version}.${status.outdated ? ` Your calibration was made for ${status.fitted_for}, so it is not being used. Label again to calibrate the new model.` : ""}` })));

    wrap.append(renderUsing(status));

    const current = calib.queue[0];
    const card = h("section", { class: "card detail" });
    if (current) {
      card.append(h("div", { class: "small muted", text: `${calib.queue.length} left in this batch` }),
        h("h2", { text: current.subject || "(no subject)" }),
        h("div", { class: "muted small", text: `From ${current.from} · ${when(current.received)}` }),
        h("p", { class: "preview-box", text: current.preview || "" }),
        h("div", { class: "row" },
          h("button", { class: "btn primary", type: "button", text: "Normal email", onclick: () => labelCurrent("legitimate") }),
          h("button", { class: "btn", type: "button", text: "Spam", onclick: () => labelCurrent("spam") }),
          h("button", { class: "btn", type: "button", text: "Phishing", onclick: () => labelCurrent("phishing") }),
          h("button", { class: "btn", type: "button", text: "Skip", onclick: skipCurrent })));
    } else {
      card.append(h("p", { text: "Label a random sample of your recent inbox." }),
        h("button", { class: "btn primary", type: "button", text: calib.loading ? "Loading…" : "Load emails to label",
          disabled: calib.loading, onclick: loadSample }));
    }
    wrap.append(card);

    const actions = h("section", { class: "card" }, h("div", { class: "row" },
      h("button", { class: "btn primary", type: "button", id: "apply-calibration", text: "Apply my calibration",
        disabled: !status.can_fit, onclick: applyCalibration }),
      h("button", { class: "btn", type: "button", text: "Remove my labels and calibration", onclick: resetCalibration })));
    if (calib.result) {
      actions.append(h("p", { class: "small", text: `Applied to ${calib.result.examples} labeled emails. Before: ${percent(calib.result.accuracy_before)} matched your labels. After: ${percent(calib.result.accuracy_after)}.` }),
        h("p", { class: "small muted", text: calib.result.note }));
    }
    wrap.append(actions);
    if (status.active) wrap.append(renderEffect());
    return wrap;
  }

  function renderUsing(status) {
    const using = { user: "your own calibration", org: "your organization's default calibration" }[status.using] || "no calibration";
    const card = h("section", { class: "card" },
      h("div", { class: "row" }, h("strong", { text: "Currently using:" }), h("span", { id: "using", text: using })));
    const org = status.org || {};
    if (org.exists) {
      card.append(h("div", { class: "small muted", text: org.active
        ? `Organization default: published ${when(org.created_at)} from ${org.n_examples} labeled emails.`
        : "The organization default was made for an older model, so it is not being used." }));
    }
    if (state.me && state.me.is_reviewer) {
      card.append(h("div", { class: "row" },
        h("button", { class: "btn", type: "button", id: "publish-org", disabled: !status.active,
          text: "Publish my calibration as the organization default", onclick: publishOrg }),
        org.exists ? h("button", { class: "btn", type: "button", id: "remove-org", text: "Remove the organization default", onclick: removeOrg }) : null),
        h("div", { class: "small muted", text: "Publishing shares only your three correction numbers, no emails, labels or scores. It applies to every user who has no calibration of their own." }));
    }
    return card;
  }

  async function orgAction(path, method, done) {
    try {
      state.calib.status = await api(path, { method });
      state.calib.effect = null; inboxIsStale(); say(done);
    } catch (error) { handle(error); }
    render();
  }
  const publishOrg = () => orgAction("/calibration/org/publish", "POST", "Published as the organization default.");
  const removeOrg = () => orgAction("/calibration/org", "DELETE", "Organization default removed.");

  const VERDICT_NAMES = { phishing: "Likely phishing", review: "Needs review", spam: "Looks like spam", legitimate: "No strong signs" };

  function renderEffect() {
    const calib = state.calib, effect = calib.effect;
    const card = h("section", { class: "card" }, h("h2", { text: "What it changed in your latest emails" }));
    if (calib.effectLoading) { card.append(loadingBar("Checking your latest emails"), h("div", { class: "small muted", text: "Checking your latest emails…" })); return card; }
    if (!effect) {
      card.append(h("button", { class: "btn", type: "button", text: "Show the effect on my latest emails", onclick: loadEffect }));
      return card;
    }
    const table = h("table", { class: "effect" }, h("thead", {}, h("tr", {}, h("th", { text: "Verdict" }), h("th", { text: "Before" }), h("th", { text: "After" }))),
      h("tbody", {}, Object.keys(VERDICT_NAMES).map((key) => h("tr", {}, h("td", { text: VERDICT_NAMES[key] }),
        h("td", { text: String(effect.before[key]) }), h("td", { text: String(effect.after[key]) })))));
    card.append(h("div", { class: "small muted", text: `Your ${effect.emails} newest emails, scored without and with your calibration. Nothing is stored.` }), table);
    if (!effect.changed_count) card.append(h("p", { class: "small", text: "No email changed its verdict." }));
    else {
      card.append(h("p", { class: "small", text: `${effect.changed_count} email${effect.changed_count === 1 ? "" : "s"} changed${effect.changed_count > effect.changed.length ? ` (showing ${effect.changed.length})` : ""}:` }),
        h("ul", { class: "changed" }, effect.changed.map((item) => h("li", {},
          h("span", { text: item.subject || "(no subject)" }), " ",
          h("span", { class: "muted small", text: `${VERDICT_NAMES[item.before]} → ${VERDICT_NAMES[item.after]}` })))));
    }
    card.append(h("button", { class: "btn", type: "button", text: "Check again", onclick: loadEffect }));
    return card;
  }

  async function loadEffect() {
    state.calib.effectLoading = true; render();
    try { state.calib.effect = await api("/calibration/preview?limit=25"); } catch (error) { handle(error); }
    state.calib.effectLoading = false; render();
  }

  async function loadCalibStatus() {
    try { state.calib.status = await api("/calibration/status"); } catch (error) { handle(error); }
    render();
  }
  async function loadSample() {
    state.calib.loading = true; render();
    try {
      const data = await api("/calibration/sample?n=10");
      state.calib.queue = data.emails; state.calib.status = data.status;
      if (!data.emails.length) say("No unlabeled emails left in your recent inbox.");
    } catch (error) { handle(error); }
    state.calib.loading = false; render();
  }
  async function labelCurrent(label) {
    const current = state.calib.queue[0];
    if (!current) return;
    try {
      state.calib.status = await api("/calibration/label", { json: { message_id: current.id, label } });
      state.calib.queue.shift(); state.calib.result = null;
    } catch (error) { handle(error); return; }
    render();
    if (!state.calib.queue.length && state.calib.status && !state.calib.status.can_fit) loadSample();
  }
  function skipCurrent() { state.calib.queue.shift(); render(); }
  function inboxIsStale() { state.inboxLoaded = false; state.messages = []; state.selectedId = null; state.detail = null; }
  async function applyCalibration() {
    try {
      const data = await api("/calibration/fit", { method: "POST" });
      state.calib.result = data.result; state.calib.status = data.status; state.calib.effect = null; inboxIsStale();
      say("Calibration applied.");
    } catch (error) { handle(error); }
    render();
    if (state.calib.status && state.calib.status.active) loadEffect();
  }
  async function resetCalibration() {
    try {
      state.calib.status = await api("/calibration/reset", { method: "DELETE" });
      state.calib.queue = []; state.calib.result = null; state.calib.effect = null; inboxIsStale();
      say("Your labels and calibration were removed.");
    } catch (error) { handle(error); }
    render();
  }

  // ---------- render ----------
  function render() {
    renderNav();
    const view = $("#view");
    if (state.booting) {
      view.replaceChildren(h("section", { class: "card hero" }, loadingBar("Signing you in"), h("p", { text: "Signing you in…" })));
      return;
    }
    if (!state.me) { view.replaceChildren(renderSignedOut()); return; }
    if (state.view === "calibrate") { view.replaceChildren(renderCalibrate()); return; }
    view.replaceChildren(state.view === "review" && state.me.is_reviewer ? renderReview() : renderInbox());
  }

  document.addEventListener("DOMContentLoaded", loadMe);
})();
