function $(sel) { return document.querySelector(sel); }
function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

async function getJSON(url) {
  const res = await fetch(url, { headers: { Accept: "application/json" } });
  if (res.status === 403) {
    const err = new Error("forbidden");
    err.status = 403;
    throw err;
  }
  if (!res.ok) throw new Error("request failed");
  return res.json();
}

function dur(sec) {
  sec = Number(sec) || 0;
  if (sec < 60) return sec + "s";
  const m = Math.floor(sec / 60);
  if (m < 60) return m + "m";
  return Math.floor(m / 60) + "h " + (m % 60) + "m";
}
function clock(v) {
  const d = new Date(v);
  if (!v || Number.isNaN(d.getTime())) return el("span", "");
  const span = el("span", d.toLocaleTimeString());
  span.title = d.toLocaleString();
  return span;
}
function table(headers, rows) {
  const wrap = el("div", null, "table-wrap");
  const t = document.createElement("table");
  const hr = document.createElement("tr");
  headers.forEach((h) => hr.appendChild(el("th", h)));
  t.appendChild(document.createElement("thead")).appendChild(hr);
  const tb = t.appendChild(document.createElement("tbody"));
  if (!rows.length) {
    const td = el("td", "Nothing to show.", "empty");
    td.colSpan = headers.length;
    tb.appendChild(document.createElement("tr")).appendChild(td);
  }
  rows.forEach((cells) => {
    const tr = tb.appendChild(document.createElement("tr"));
    cells.forEach((c) => {
      const td = tr.appendChild(document.createElement("td"));
      if (c instanceof Node) td.appendChild(c);
      else td.textContent = c == null ? "" : String(c);
    });
  });
  wrap.appendChild(t);
  return wrap;
}
function join(list) { return (list || []).join(", "); }

function serviceAnswer(s) {
  if (!s.from) return s.name;
  if (s.from === "upstream") return s.name + ", not in netmap, forwarded";
  return s.name + (s.from === "netmap" ? " netmap " : " fallback ") + (s.resolved || []).join(" ");
}
function ruleTarget(r) {
  if (r.nxdomain) return "NXDOMAIN";
  if (r.service) return serviceAnswer(r.service);
  if (r.static) return [].concat(r.static.a || [], r.static.aaaa || []).join(" ");
  if (r.ipnames) return "site " + r.ipnames.site_id;
  return join(r.backends) || "default";
}
function ruleKind(r) {
  return (r.kind || "") + (r.priority ? " (priority " + r.priority + ")" : "");
}
function ruleRow(r) {
  return [
    el("span", r.domain, "mono"),
    ruleKind(r),
    el("span", ruleTarget(r), "mono"),
    r.translate_id == null ? "" : String(r.translate_id),
    r.source || "",
    r.from || ""
  ];
}
const ruleHeaders = ["Key", "Kind", "Upstreams or addresses", "translateid", "Source", "From"];

// identity is the one line used for a caller everywhere on the page: node,
// address, and the user login, or the tags of a tagged node.
function identity(node, ip, user, tags) {
  return [node, ip, user || join(tags)].filter(Boolean).join(" · ");
}

function viewerText(v) {
  if (!v) return "";
  const who = v.login || v.name || v.node || "";
  if (!who) return "";
  let text = "Viewing as " + who + (v.via_proxy ? " via proxy" : "");
  if (v.granted_cap) text += " with " + v.granted_cap;
  return text;
}

async function renderStatus() {
  const c = await getJSON("/api/config");
  const parts = [
    c.version || "dev",
    "up " + dur(c.uptime_sec),
    (c.listeners || []).map((l) => (l.service || l.proto) + " " + l.addr).join(", ") || "no listeners",
    c.cap_name ? "capability " + c.cap_name : "",
    c.rules_only ? "grants off" : "grants on",
    c.refuse_unmatched ? "unmatched refused" : "unmatched forwarded"
  ];
  const a = c.caches && c.caches.answer;
  if (a && a.enabled) parts.push("cache " + a.entries + " entries, " + (a.hits || 0) + " hits, " + (a.misses || 0) + " misses");
  else parts.push("cache off");
  $("#status").textContent = parts.filter(Boolean).join(" · ");
  $("#viewer").textContent = viewerText(c.viewer);
  const body = $("#rules .body");
  clear(body);
  body.appendChild(table(ruleHeaders, (c.rules || []).map(ruleRow)));
}

// linkify shows text with its http and https URLs as links.
function linkify(text) {
  const span = el("span", null);
  String(text).split(/(https?:\/\/[^\s"<>]+)/).forEach((part, i) => {
    if (!part) return;
    if (i % 2 === 0) {
      span.appendChild(document.createTextNode(part));
      return;
    }
    const a = el("a", part);
    a.href = part;
    a.rel = "noopener noreferrer";
    a.target = "_blank";
    span.appendChild(a);
  });
  return span;
}

async function renderBlocked() {
  const body = $("#blocked .body");
  try {
    const data = await getJSON("/api/blocked");
    const list = data.domains || [];
    const fallback = data.default_reason || "Blocked by DNS policy";
    clear(body);
    if (!list.length) {
      body.appendChild(el("p", "No domains are blocked.", "muted"));
      return;
    }
    body.appendChild(el("p", "Each domain answers NXDOMAIN, and so do the names under it unless its rule is exact. Clients that send EDNS also get the reason as extended DNS error 15 (Blocked).", "muted"));
    body.appendChild(table(["Domain", "Reason", "Source", "From"], list.map((b) => [
      el("span", b.domain, "mono"),
      b.reason ? linkify(b.reason) : el("span", fallback, "muted"),
      b.source || "",
      b.from || ""
    ])));
  } catch (err) {
    clear(body);
    body.appendChild(el("p", err.status === 403 ? "Blocked domains are not granted to you." : "Could not load blocked domains.", "muted"));
  }
}

async function renderQueries() {
  const body = $("#queries .body");
  try {
    const data = await getJSON("/api/queries");
    clear(body);
    if (!data.enabled) {
      body.appendChild(el("p", "The query log is off.", "muted"));
      return;
    }
    body.appendChild(table(["Time", "From", "Name", "Type", "Action", "Rcode", "Latency", "Cache"], (data.queries || []).map((q) => [
      clock(q.time),
      el("span", identity(q.node, q.peer_ip, q.user, q.tags), "mono"),
      el("span", q.name, "mono"),
      q.type,
      q.action || "",
      q.rcode,
      q.latency_ms + " ms",
      q.cache || ""
    ])));
  } catch (err) {
    clear(body);
    body.appendChild(el("p", err.status === 403 ? "Recent queries need an auditor capability or group." : "Could not load queries.", "muted"));
  }
}

async function renderPeers() {
  const body = $("#peers .body");
  try {
    const data = await getJSON("/api/peers");
    const open = new Set(Array.from(body.querySelectorAll("details[open]")).map((d) => d.dataset.node));
    clear(body);
    if (data.scope === "self") body.appendChild(el("p", "Showing your own node. Other peers and raw grant values need an auditor capability or group.", "muted"));
    if (!(data.peers || []).length) {
      body.appendChild(el("p", "No peers seen yet.", "muted"));
      return;
    }
    data.peers.forEach((p) => {
      const d = el("details", null, "peer");
      d.dataset.node = p.node;
      if (open.has(p.node)) d.open = true;
      const ip = (p.ips || [])[0] || "";
      const summary = el("summary", null);
      summary.appendChild(el("span", identity(p.node, ip, p.user, p.tags), "mono"));
      summary.appendChild(el("span", " · " + (p.summary || "no rules"), "muted"));
      d.appendChild(summary);
      if (data.scope === "self") {
        d.appendChild(table(["Key", "Kind", "Source", "From"], (p.rules || []).map((r) => [el("span", r.domain, "mono"), ruleKind(r), r.source || "", r.from || ""])));
      } else {
        d.appendChild(table(ruleHeaders, (p.rules || []).map(ruleRow)));
      }
      if ((p.caps || []).length) {
        d.appendChild(el("p", "Raw grant values under the capability", "muted"));
        p.caps.forEach((c) => d.appendChild(el("pre", c, "mono")));
      }
      body.appendChild(d);
    });
  } catch (err) {
    clear(body);
    body.appendChild(el("p", "Could not load peers.", "muted"));
  }
}

function field(name, label, placeholder) {
  const input = document.createElement("input");
  input.name = name;
  input.placeholder = placeholder || label;
  input.setAttribute("aria-label", label);
  return input;
}

function renderLookup() {
  const section = $("#lookup");
  const form = el("form", null, "lookup");
  form.appendChild(field("name", "Name", "app.example.internal"));
  const type = document.createElement("select");
  type.name = "type";
  ["A", "AAAA", "TXT", "CNAME", "NS", "SOA", "MX", "SRV", "PTR"].forEach((t) => type.appendChild(el("option", t)));
  form.appendChild(type);
  form.appendChild(field("peer", "Peer IP", "your address"));
  const forward = document.createElement("label");
  const box = document.createElement("input");
  box.type = "checkbox";
  forward.appendChild(box);
  forward.appendChild(document.createTextNode(" Resolve upstream"));
  form.appendChild(forward);
  const go = el("button", "Show", "primary");
  go.type = "submit";
  form.appendChild(go);
  const out = el("div", null, "answers");
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = new FormData(form);
    const params = new URLSearchParams({ name: fd.get("name") || "", type: fd.get("type") || "A", peer: fd.get("peer") || "" });
    if (box.checked) params.set("forward", "1");
    clear(out);
    try {
      const d = await getJSON("/api/lookup?" + params.toString());
      if (d.scope === "self") out.appendChild(el("p", "Showing your own address. Another peer needs an auditor capability or group.", "muted"));
      const who = identity(d.node, d.peer, d.user, d.tags);
      out.appendChild(el("p", (who ? who + ": " : "") + (d.matched ? "matched " + d.rule.domain : "no rule matched") + ", action " + (d.action || "default") + (d.rewrite_to ? ", rewritten to " + d.rewrite_to : "") + ", cache " + (d.cache || "off")));
      if (d.rule) out.appendChild(table(ruleHeaders, [ruleRow(d.rule)]));
      if (d.forwarded) {
        out.appendChild(el("p", "Upstream: " + (d.rcode || "") + (d.error ? " " + d.error : "") + ((d.upstreams || []).length ? " from " + d.upstreams.join(", ") : "")));
        (d.answers || []).forEach((a) => out.appendChild(el("div", a, "mono")));
      }
    } catch (err) {
      out.appendChild(el("p", err.status === 403 ? "Lookup for that peer is not allowed." : "Lookup failed.", "muted"));
    }
  });
  section.appendChild(form);
  section.appendChild(out);
}

async function refresh() {
  try {
    await renderStatus();
  } catch (err) {
    $("#status").textContent = err.status === 403 ? "This page is not granted to you." : "The status page could not load.";
  }
  await renderBlocked();
  await renderPeers();
  await renderQueries();
}

renderLookup();
refresh();
setInterval(refresh, 5000);
