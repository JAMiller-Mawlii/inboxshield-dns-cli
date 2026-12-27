#!/usr/bin/env node
// inboxshield-dns-cli: zero-dependency email deliverability DNS audit over DNS-over-HTTPS.
// Requires Node.js 18 or newer. MIT License.

import process from "node:process";

const VERSION = "1.0.0";
const DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";
const WEB_AUDITOR = "https://inboxshield.mawlii.com/";
const TIMEOUT_MS = 10000;

const DEFAULT_DKIM_SELECTORS = [
  "google", "default", "selector1", "selector2", "k1", "k2", "k3",
  "s1", "s2", "mail", "dkim", "smtp", "mandrill", "zoho", "mxvault",
  "protonmail", "protonmail2", "protonmail3", "fm1", "fm2", "fm3",
  "sig1", "everlytic", "scph0123", "amazonses",
];

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code, text) => (useColor ? `\u001b[${code}m${text}\u001b[0m` : text);
const colors = { pass: "32", warn: "33", fail: "31", dim: "2", bold: "1", cyan: "36" };

function usage() {
  return `inboxshield-dns v${VERSION}

Audit email deliverability DNS records (SPF, DKIM, DMARC, MX) over DNS-over-HTTPS.

Usage:
  inboxshield-dns <domain> [options]
  npx inboxshield-dns <domain>

Options:
  -s, --selector <name>   Also check this DKIM selector (repeatable)
      --json              Print the full result as JSON
      --no-color          Disable colored output
  -h, --help              Show this help
  -v, --version           Show the version

Examples:
  inboxshield-dns example.com
  inboxshield-dns example.com --selector mailjet
  inboxshield-dns example.com --json

Hosted instant web auditor: ${WEB_AUDITOR}
`;
}

function parseArgs(argv) {
  const opts = { domain: null, selectors: [], json: false, help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") opts.help = true;
    else if (arg === "-v" || arg === "--version") opts.version = true;
    else if (arg === "--json") opts.json = true;
    else if (arg === "--no-color") { /* handled via env below */ process.env.NO_COLOR = "1"; }
    else if (arg === "-s" || arg === "--selector") {
      const value = argv[++i];
      if (!value) throw new Error("--selector needs a selector name");
      opts.selectors.push(value);
    } else if (arg.startsWith("--selector=")) {
      opts.selectors.push(arg.slice("--selector=".length));
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!opts.domain) {
      opts.domain = arg;
    } else {
      throw new Error(`Unexpected argument: ${arg}`);
    }
  }
  return opts;
}

function normalizeDomain(input) {
  let value = String(input).trim().toLowerCase();
  value = value.replace(/^[a-z]+:\/\//, "").split(/[/?#]/)[0].replace(/:\d+$/, "").replace(/\.$/, "");
  if (value.includes("@")) value = value.split("@").pop();
  if (value.startsWith("www.") && value.split(".").length > 2) value = value.slice(4);
  try {
    value = new URL(`http://${value}`).hostname;
  } catch {
    throw new Error(`Invalid domain: ${input}`);
  }
  if (!/^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/.test(value)) {
    throw new Error(`Invalid domain: ${input}`);
  }
  return value;
}

async function dohQuery(name, type) {
  const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(name)}&type=${type}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(url, { headers: { accept: "application/dns-json" }, signal: controller.signal });
    if (!res.ok) throw new Error(`DNS query failed for ${name} (${type}): HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

// Join split TXT character-strings ("part1" "part2") into one string.
function txtValue(data) {
  const parts = [];
  const re = /"((?:[^"\\]|\\.)*)"/g;
  let m;
  while ((m = re.exec(data)) !== null) parts.push(m[1].replace(/\\(.)/g, "$1"));
  return parts.length ? parts.join("") : data;
}

async function txtRecords(name) {
  const json = await dohQuery(name, "TXT");
  if (json.Status === 3) return { nxdomain: true, records: [] };
  if (json.Status !== 0) throw new Error(`DNS query for ${name} returned status ${json.Status}`);
  const records = (json.Answer || []).filter((a) => a.type === 16).map((a) => txtValue(a.data));
  return { nxdomain: false, records };
}

async function mxRecords(name) {
  const json = await dohQuery(name, "MX");
  if (json.Status !== 0 && json.Status !== 3) throw new Error(`DNS query for ${name} MX returned status ${json.Status}`);
  return (json.Answer || [])
    .filter((a) => a.type === 15)
    .map((a) => {
      const [priority, host] = a.data.split(/\s+/);
      return { priority: Number(priority), host: (host || "").replace(/\.$/, "") };
    })
    .sort((a, b) => a.priority - b.priority);
}

function parseTags(record) {
  const tags = {};
  for (const part of record.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    tags[part.slice(0, idx).trim().toLowerCase()] = part.slice(idx + 1).trim();
  }
  return tags;
}

const check = (id, label, status, detail, points, max) => ({ id, label, status, detail, points, max });

function evaluateMx(mx) {
  if (!mx.length) return check("mx", "MX records", "fail", "No MX records found. Mail sent to this domain cannot be delivered.", 0, 15);
  const nullMx = mx.length === 1 && (mx[0].host === "" || mx[0].host === ".");
  if (nullMx) return check("mx", "MX records", "fail", "Null MX record (0 .) published: this domain declares it accepts no mail.", 0, 15);
  const list = mx.map((r) => `${r.priority} ${r.host}`).join(", ");
  if (mx.length === 1) return check("mx", "MX records", "warn", `1 MX record (${list}). A second MX host adds redundancy.`, 11, 15);
  return check("mx", "MX records", "pass", `${mx.length} MX records: ${list}`, 15, 15);
}

function evaluateSpf(records) {
  const spf = records.filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
  if (!spf.length) return { result: check("spf", "SPF", "fail", "No SPF record found. Add a TXT record starting with v=spf1.", 0, 30), record: null };
  if (spf.length > 1) return { result: check("spf", "SPF", "fail", `${spf.length} SPF records found. RFC 7208 allows only one; receivers return permerror.`, 5, 30), record: spf[0] };
  const record = spf[0].trim();
  const terms = record.split(/\s+/).slice(1);
  const lookupTerms = terms.filter((t) => /^(?:[+\-~?])?(include:|a$|a:|a\/|mx$|mx:|mx\/|ptr|exists:|redirect=)/i.test(t));
  const all = terms.find((t) => /^(?:[+\-~?])?all$/i.test(t));
  const redirect = terms.find((t) => /^redirect=/i.test(t));
  const notes = [];
  let status = "pass";
  let points = 30;

  if (lookupTerms.length > 10) {
    status = "fail"; points = 8;
    notes.push(`${lookupTerms.length} DNS-lookup mechanisms at the top level (limit is 10)`);
  } else if (lookupTerms.length >= 8) {
    notes.push(`${lookupTerms.length} top-level DNS-lookup mechanisms (limit is 10, nested includes count too)`);
  }

  if (terms.some((t) => /^[+]?ptr/i.test(t))) {
    if (status === "pass") status = "warn";
    points = Math.min(points, 20);
    notes.push("uses the deprecated ptr mechanism");
  }

  if (!all && !redirect) {
    if (status === "pass") status = "warn";
    points = Math.min(points, 18);
    notes.push("no all mechanism or redirect= modifier, so unmatched senders get a neutral result");
  } else if (all) {
    const qualifier = /^[+\-~?]/.test(all) ? all[0] : "+";
    if (qualifier === "+") {
      status = "fail"; points = Math.min(points, 5);
      notes.push("+all allows any server to send as this domain");
    } else if (qualifier === "?") {
      if (status === "pass") status = "warn";
      points = Math.min(points, 15);
      notes.push("?all is neutral and gives receivers no guidance");
    } else if (qualifier === "~") {
      notes.push("~all (softfail)");
    } else {
      notes.push("-all (hardfail)");
    }
  } else {
    notes.push(`redirects with ${redirect}`);
  }

  const detail = `${record}${notes.length ? "  [" + notes.join("; ") + "]" : ""}`;
  return { result: check("spf", "SPF", status, detail, points, 30), record };
}

function evaluateDmarc(records, nxdomain) {
  const dmarc = records.filter((r) => /^v=DMARC1(\s*;|\s*$)/i.test(r.trim()));
  if (nxdomain || !dmarc.length) {
    return { result: check("dmarc", "DMARC", "fail", "No DMARC record found at _dmarc. Add a TXT record starting with v=DMARC1.", 0, 30), record: null, policy: null };
  }
  if (dmarc.length > 1) {
    return { result: check("dmarc", "DMARC", "fail", `${dmarc.length} DMARC records found. Receivers ignore DMARC when more than one exists.`, 5, 30), record: dmarc[0], policy: null };
  }
  const record = dmarc[0].trim();
  const tags = parseTags(record);
  const policy = (tags.p || "").toLowerCase();
  const sub = (tags.sp || policy).toLowerCase();
  const pct = tags.pct === undefined ? 100 : Number(tags.pct);
  const notes = [];
  let status = "pass";
  let points = 30;

  if (!policy) {
    status = "fail"; points = 5;
    notes.push("missing required p= tag");
  } else if (policy === "none") {
    status = "warn"; points = 15;
    notes.push("p=none only monitors; spoofed mail is still delivered");
  } else if (policy === "quarantine") {
    points = 26;
    notes.push("p=quarantine");
  } else if (policy === "reject") {
    notes.push("p=reject");
  } else {
    status = "fail"; points = 5;
    notes.push(`unknown policy p=${policy}`);
  }

  if (policy && sub === "none" && policy !== "none") {
    if (status === "pass") status = "warn";
    points = Math.min(points, 20);
    notes.push("sp=none leaves subdomains unprotected");
  }
  if (Number.isFinite(pct) && pct < 100) {
    if (status === "pass") status = "warn";
    points = Math.min(points, 20);
    notes.push(`pct=${pct} applies the policy to only part of the mail`);
  }
  if (!tags.rua) notes.push("no rua= address for aggregate reports");
  else notes.push("aggregate reports enabled");

  return { result: check("dmarc", "DMARC", status, `${record}  [${notes.join("; ")}]`, points, 30), record, policy };
}

async function evaluateDkim(domain, extraSelectors) {
  const selectors = [...new Set([...extraSelectors, ...DEFAULT_DKIM_SELECTORS])];
  // A wildcard such as *._domainkey.<domain> answers every selector, so probe a random name to detect it.
  const probeName = `sr${Date.now().toString(36)}probe._domainkey.${domain}`;
  let wildcard = null;
  try {
    const probe = await txtRecords(probeName);
    wildcard = probe.records.find((r) => /(^|;)\s*(v=DKIM1|k=|p=)/i.test(r)) || null;
  } catch {
    wildcard = null;
  }
  const found = [];
  const results = await Promise.all(selectors.map(async (selector) => {
    const name = `${selector}._domainkey.${domain}`;
    try {
      const [txt, cname] = await Promise.all([txtRecords(name), dohQuery(name, "CNAME")]);
      const cnameTarget = (cname.Answer || []).find((a) => a.type === 5);
      const key = txt.records.find((r) => /(^|;)\s*(v=DKIM1|k=|p=)/i.test(r));
      if (!key) return null;
      const tags = parseTags(key);
      return { selector, revoked: tags.p === "", testing: /(^|:)y(:|$)/i.test(tags.t || ""), cname: cnameTarget ? cnameTarget.data.replace(/\.$/, "") : null };
    } catch {
      return null;
    }
  }));
  for (const r of results) if (r) found.push(r);

  if (wildcard !== null) {
    const tags = parseTags(wildcard);
    if (tags.p === "") return check("dkim", "DKIM", "warn", "A wildcard record (*._domainkey) publishes an empty, revoked DKIM key (p=) for every selector. No active DKIM key can be confirmed from DNS.", 8, 25);
    return check("dkim", "DKIM", "warn", "A wildcard record (*._domainkey) answers every selector, so individual DKIM keys cannot be confirmed from DNS.", 12, 25);
  }
  if (!found.length) {
    return check("dkim", "DKIM", "warn", `No DKIM key found on ${selectors.length} common selectors. DKIM selectors cannot be listed from DNS, so pass yours with --selector <name>.`, 8, 25);
  }
  const active = found.filter((f) => !f.revoked);
  const summary = found.map((f) => `${f.selector}${f.revoked ? " (revoked)" : ""}${f.testing ? " (testing)" : ""}${f.cname ? " -> " + f.cname : ""}`).join(", ");
  if (!active.length) return check("dkim", "DKIM", "fail", `DKIM records found but every key is revoked (empty p=): ${summary}`, 3, 25);
  if (active.every((f) => f.testing)) return check("dkim", "DKIM", "warn", `DKIM key found but flagged as testing (t=y): ${summary}`, 15, 25);
  return check("dkim", "DKIM", "pass", `DKIM key found for selector ${summary}`, 25, 25);
}

function grade(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

async function audit(domain, extraSelectors) {
  const [mx, apex, dmarcTxt, dkim] = await Promise.all([
    mxRecords(domain),
    txtRecords(domain),
    txtRecords(`_dmarc.${domain}`),
    evaluateDkim(domain, extraSelectors),
  ]);
  const spf = evaluateSpf(apex.records);
  const dmarc = evaluateDmarc(dmarcTxt.records, dmarcTxt.nxdomain);
  const checks = [evaluateMx(mx), spf.result, dkim, dmarc.result];

  const score = checks.reduce((sum, c) => sum + c.points, 0);
  return {
    domain,
    score,
    grade: grade(score),
    checks,
    records: { mx, spf: spf.record, dmarc: dmarc.record },
    shareUrl: `${WEB_AUDITOR}?domain=${encodeURIComponent(domain)}`,
  };
}

function badge(status) {
  const text = { pass: " PASS ", warn: " WARN ", fail: " FAIL " }[status];
  return paint(colors[status], text);
}

function printReport(report) {
  const line = "-".repeat(64);
  console.log("");
  console.log(paint(colors.bold, `InboxShield DNS audit: ${report.domain}`));
  console.log(paint(colors.dim, line));
  for (const c of report.checks) {
    console.log(`[${badge(c.status)}] ${c.label.padEnd(11)} ${c.points}/${c.max}`);
    console.log(`         ${paint(colors.dim, c.detail)}`);
  }
  console.log(paint(colors.dim, line));
  const scoreColor = report.score >= 80 ? colors.pass : report.score >= 50 ? colors.warn : colors.fail;
  console.log(`Score: ${paint(scoreColor, `${report.score}/100`)}  Grade: ${paint(scoreColor, report.grade)}`);
  const fixes = report.checks.filter((c) => c.status !== "pass");
  if (fixes.length) console.log(`Needs attention: ${fixes.map((c) => c.label).join(", ")}`);
  console.log("");
  console.log(`Full web report: ${paint(colors.cyan, report.shareUrl)}`);
  console.log("");
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}\n`);
    console.error(usage());
    process.exitCode = 1;
    return;
  }
  if (opts.help) { console.log(usage()); return; }
  if (opts.version) { console.log(VERSION); return; }
  if (!opts.domain) {
    console.error(usage());
    process.exitCode = 1;
    return;
  }

  let domain;
  try {
    domain = normalizeDomain(opts.domain);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exitCode = 1;
    return;
  }

  try {
    const report = await audit(domain, opts.selectors.map((s) => s.trim()).filter(Boolean));
    if (opts.json) console.log(JSON.stringify(report, null, 2));
    else printReport(report);
  } catch (err) {
    console.error(`Error: ${err.name === "AbortError" ? "DNS query timed out" : err.message}`);
    process.exitCode = 2;
  }
}

main();
