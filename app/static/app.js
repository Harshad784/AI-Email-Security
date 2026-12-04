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
    me: null, view: "inbox", limit: 25,
    messages: [], inboxLoaded: false, inboxLoading: false,
    selectedId: null, detail: null, detailLoading: false, reportInfo: null,
    stats: null, queue: [], queueFilter: "open", selectedReport: null,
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
      text: "Inbox", onclick: () => { state.view = "inbox"; render(); } }));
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
      h("span", { class: "small muted", text: "Verdicts are decision support, not a guarantee." }));

    const list = h("div", { class: "card list", role: "list", "aria-label": "Messages" });
    if (state.inboxLoading && !state.messages.length) list.append(h("div", { class: "empty", text: "Reading your inbox…" }));
    else if (!state.messages.length) list.append(h("div", { class: "empty", text: "No messages found in your Inbox." }));
    for (const message of state.messages) {
      const verdict = verdictOf(message.analysis);
      list.append(h("button", { class: "item", type: "button", role: "listitem",
        "aria-current": message.id === state.selectedId ? "true" : null, onclick: () => selectMessage(message.id) },
        h("div", { class: "item-top" },
          h("div", { class: "item-subject", text: message.subject || "(no subject)" })),
        h("div", { class: "item-from", text: shortSender(message.from) }),
        h("div", { class: "item-preview", text: message.preview || "" }),
        h("div", { class: "item-meta" },
          h("span", { class: "small muted", text: when(message.received) }),
          h("span", { class: `badge ${verdict.cls}`, text: verdict.text }))));
    }
    return h("div", {}, toolbar, h("div", { class: "layout" }, list, renderDetail()));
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
      h("strong", { text: verdict.headline }),
      h("div", { text: analysis ? analysis.summary : "This email could not be analyzed." })));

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

    if (state.detailLoading && !detail) box.append(h("div", { class: "muted small", text: "Loading the evidence…" }));
    if (detail) box.append(renderPanels(detail.analysis));
    box.append(renderReport(summary));
    return box;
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
    try { state.me = await api("/auth/me"); } catch (error) { state.me = null; if (error.status !== 401) say(explain(error), true); }
    render();
    if (state.me) loadInbox(false);
  }

  async function loadInbox(force) {
    if (state.inboxLoading || (state.inboxLoaded && !force)) return;
    state.inboxLoading = true; render();
    try {
      const data = await api(`/mail/messages?limit=${state.limit}`);
      state.messages = data.messages; state.inboxLoaded = true;
      if (!state.messages.some((m) => m.id === state.selectedId)) { state.selectedId = null; state.detail = null; }
    } catch (error) { handle(error); }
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

  // ---------- render ----------
  function render() {
    renderNav();
    const view = $("#view");
    if (!state.me) { view.replaceChildren(renderSignedOut()); return; }
    view.replaceChildren(state.view === "review" && state.me.is_reviewer ? renderReview() : renderInbox());
  }

  document.addEventListener("DOMContentLoaded", loadMe);
})();
