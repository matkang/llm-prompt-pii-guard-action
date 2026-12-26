"use strict";
/** GitHub Action entrypoint for LLM Prompt, RAG PII & Trojan-Source Security Guard. */
const fs = require("node:fs");
const path = require("node:path");
const s = require("./scanner.js");
const rules = require("./rules.js");
const { buildSarif, TOOL_DISPLAY } = require("./sarif.js");

const { RULES, RULE_BY_ID, analyzeText, safeText } = rules;
const VERSION = "1.0.0";
const OUTPUTS = ["total-findings", "high-count", "medium-count", "low-count", "files-scanned", "sarif-file", "passed"];
const FAIL_LEVELS = ["high", "medium", "low", "none"];
const SEV_RANK = { low: 1, medium: 2, high: 3 };
const GUMROAD_URL = "https://vortex4844.gumroad.com/l/llm-rag-data-engineering-kit-2026";
const PLAYGROUND = "https://rag-data-kit.minjae-nova.workers.dev";
const GUMROAD_STORE = "https://vortex4844.gumroad.com";
const RAPIDAPI_URL = "https://rapidapi.com/user/minjaenova";

const escData = (x) => String(x).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escProp = (x) => escData(x).replace(/:/g, "%3A").replace(/,/g, "%2C");

function annotate(kind, message, props = {}) {
  const p = Object.entries(props)
    .filter(([, v]) => v !== undefined && v !== null && v !== "")
    .map(([k, v]) => k + "=" + escProp(v))
    .join(",");
  process.stdout.write("::" + kind + (p ? " " + p : "") + "::" + escData(message) + "\n");
}

function setOutput(name, value, env = process.env) {
  const v = String(value ?? "");
  let line;
  if (v.includes("\n") || v.includes("\r")) {
    let delim = "ghadelim_" + Math.random().toString(36).slice(2);
    while (v.includes(delim)) delim += "x";
    line = name + "<<" + delim + "\n" + v + "\n" + delim + "\n";
  } else {
    line = name + "=" + v + "\n";
  }
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, line);
  else process.stdout.write("[output] " + name + "=" + v + "\n");
}

function appendSummary(text, env = process.env) {
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, text + "\n");
}

function input(env, name, fallback) {
  let v = env["INPUT_" + name.replace(/ /g, "_").toUpperCase()];
  if (v === undefined) v = env["INPUT_" + name.replace(/-/g, "_").replace(/ /g, "_").toUpperCase()];
  return v === undefined || String(v).trim() === "" ? fallback : String(v).trim();
}

function parseBool(raw, name, fallback) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const v = String(raw).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(v)) return true;
  if (["false", "0", "no", "off"].includes(v)) return false;
  throw new Error("Input '" + name + "' must be 'true' or 'false'; got '" + raw + "'.");
}

function parseIgnoreRules(raw) {
  const ids = new Set();
  const unknown = [];
  for (const tok of s.parseList(raw)) {
    const id = tok.toUpperCase();
    if (RULE_BY_ID.has(id)) { ids.add(id); continue; }
    const byKey = RULES.find((r) => r.key.toUpperCase() === id || r.name.toUpperCase() === id);
    if (byKey) ids.add(byKey.ruleId);
    else unknown.push(tok);
  }
  return { ids, unknown };
}

function readConfig(env = process.env) {
  const failOn = input(env, "fail-on", "high").toLowerCase();
  if (!FAIL_LEVELS.includes(failOn)) throw new Error("Input 'fail-on' must be one of high, medium, low, none; got '" + failOn + "'.");
  const ign = parseIgnoreRules(input(env, "ignore-rules", ""));
  const excludeRaw = input(env, "exclude-paths", "");
  return {
    path: input(env, "path", "."),
    failOn,
    sarifFile: input(env, "sarif-file", "llm-prompt-guard.sarif"),
    checkEmails: parseBool(input(env, "check-emails", "false"), "check-emails", false),
    ignore: ign.ids,
    unknownIgnore: ign.unknown,
    excludeRaw,
    excludes: s.parseExcludes(excludeRaw),
  };
}

/** Scan every discovered prompt/RAG/instruction file. */
function scanTarget(target, cfg) {
  const disc = s.discover(target, { excludes: cfg.excludes });
  const findings = [];
  const ignored = [];
  const scanned = [];
  const notes = [];
  for (const f of disc.files) {
    const text = s.readTextSafe(f.abs);
    if (text == null) { notes.push("Skipped unreadable, binary or oversized file " + f.rel + "."); continue; }
    scanned.push(f.rel);
    for (const x of analyzeText(text, { checkEmails: cfg.checkEmails })) {
      const item = { ...x, file: f.rel };
      if (cfg.ignore.has(x.ruleId)) ignored.push(item);
      else findings.push(item);
    }
  }
  const order = (a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.column - b.column || a.ruleId.localeCompare(b.ruleId);
  findings.sort(order);
  ignored.sort(order);
  return { findings, ignored, filesScanned: scanned.length, scanned, notes, root: disc.root };
}

function countBySeverity(findings) {
  const c = { high: 0, medium: 0, low: 0 };
  for (const f of findings) c[f.severity]++;
  return c;
}

function breaches(counts, failOn) {
  if (failOn === "none") return false;
  const min = SEV_RANK[failOn];
  return Object.entries(counts).some(([sev, n]) => n > 0 && SEV_RANK[sev] >= min);
}

const md = (x) => String(x ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const code = (x) => "<code>" + md(x).replace(/\x60/g, "'") + "</code>";
const ICON = { high: "🔴 high", medium: "🟠 medium", low: "🟡 low" };
const CAT = { secret: "Secret", pii: "PII", trojan_source: "Trojan-Source", prompt_injection: "Prompt injection" };

function buildSummary({ cfg, result, counts, passed }) {
  const L = [];
  const findings = result.findings;
  L.push("# " + TOOL_DISPLAY);
  L.push("");
  const status = passed
    ? (findings.length ? "✅ Passed (no findings at or above fail-on: " + cfg.failOn + ")" : "✅ Passed")
    : "❌ Failed (findings at or above fail-on: " + cfg.failOn + ")";
  L.push("**" + status + "** · " + result.filesScanned + " file(s) scanned · " + findings.length + " finding(s)");
  L.push("");
  L.push("| Metric | Value |");
  L.push("|---|---|");
  L.push("| Scanned path | " + code(cfg.path) + " |");
  L.push("| Files scanned | " + result.filesScanned + " |");
  L.push("| Total findings | " + findings.length + " |");
  L.push("| 🔴 High | " + counts.high + " |");
  L.push("| 🟠 Medium | " + counts.medium + " |");
  L.push("| 🟡 Low | " + counts.low + " |");
  L.push("| fail-on | " + code(cfg.failOn) + " |");
  L.push("| Email check | " + (cfg.checkEmails ? "enabled" : "disabled (check-emails: false)") + " |");
  if (cfg.ignore.size) L.push("| Ignored rules | " + [...cfg.ignore].map(code).join(", ") + " (" + result.ignored.length + " finding(s) suppressed) |");
  if (cfg.excludeRaw) L.push("| Excluded paths | " + code(cfg.excludeRaw) + " |");
  L.push("");

  L.push("## Files");
  L.push("");
  if (!result.scanned.length) L.push("No prompt, RAG or AI instruction files found.");
  else {
    L.push("| File | Findings | High | Medium | Low |");
    L.push("|---|---:|---:|---:|---:|");
    for (const file of result.scanned.slice(0, 200)) {
      const ff = findings.filter((f) => f.file === file);
      const c = countBySeverity(ff);
      L.push("| " + code(safeText(file)) + " | " + ff.length + " | " + c.high + " | " + c.medium + " | " + c.low + " |");
    }
    if (result.scanned.length > 200) L.push("\n_…and " + (result.scanned.length - 200) + " more file(s)._");
  }
  L.push("");

  L.push("## Findings");
  L.push("");
  if (!findings.length) L.push("No PII, secrets, Trojan-Source characters or prompt-injection patterns found. 🎉");
  else {
    L.push("| Severity | Rule | Category | File | Line | Issue |");
    L.push("|---|---|---|---|---:|---|");
    const sorted = findings.slice().sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.file.localeCompare(b.file) || a.line - b.line || a.column - b.column);
    for (const f of sorted.slice(0, 150)) {
      L.push("| " + (ICON[f.severity] || f.severity) + " | " + code(f.ruleId) + " " + md(f.name) + " | " + md(CAT[f.category] || f.category) + " | " + code(safeText(f.file)) + " | " + f.line + " | " + md(safeText(f.message)) + " |");
    }
    if (findings.length > 150) L.push("\n_…and " + (findings.length - 150) + " more finding(s). See the SARIF report._");
  }
  L.push("");
  L.push("_Matched secret and PII values are always masked in this summary, in logs and in the SARIF report._");
  L.push("");
  if (result.notes.length) {
    L.push("## Notes");
    L.push("");
    for (const n of result.notes) L.push("- " + md(n));
    L.push("");
  }
  L.push("---");
  L.push("");
  L.push("<sub>" + TOOL_DISPLAY + " · Offline CLI & SDKs: [LLM & RAG Data Engineering Kit 2026](" + GUMROAD_URL + ") · Try it in the browser: [free playground](" + PLAYGROUND + ") · More developer tools: [Gumroad store](" + GUMROAD_STORE + ") · Data APIs: [RapidAPI](" + RAPIDAPI_URL + ")</sub>");
  L.push("");
  return L.join("\n");
}

function writeFileEnsured(file, content) {
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  fs.writeFileSync(file, content);
}

function fail(env, message) {
  annotate("error", message);
  for (const o of OUTPUTS) {
    let v = "0";
    if (o === "passed") v = "false";
    else if (o === "sarif-file") v = "";
    setOutput(o, v, env);
  }
  return 1;
}

async function run(env = process.env) {
  const cwd = env.GITHUB_WORKSPACE && fs.existsSync(env.GITHUB_WORKSPACE) ? env.GITHUB_WORKSPACE : process.cwd();
  let cfg;
  try {
    cfg = readConfig(env);
  } catch (err) {
    return fail(env, TOOL_DISPLAY + ": " + err.message);
  }
  const target = path.resolve(cwd, cfg.path);
  if (!fs.existsSync(target)) return fail(env, TOOL_DISPLAY + ": path not found: " + cfg.path);

  let result;
  try {
    result = scanTarget(target, cfg);
  } catch (err) {
    return fail(env, TOOL_DISPLAY + " could not scan " + cfg.path + ": " + err.message);
  }
  for (const u of cfg.unknownIgnore) {
    result.notes.push("ignore-rules: unknown rule id '" + safeText(u) + "' was ignored.");
    annotate("warning", "ignore-rules: unknown rule id '" + safeText(u) + "'.");
  }
  const findings = result.findings;
  const counts = countBySeverity(findings);
  const failed = breaches(counts, cfg.failOn);
  const passed = !failed;

  let sarifFile = "";
  if (cfg.sarifFile && cfg.sarifFile.toLowerCase() !== "none") {
    const sarif = buildSarif({ findings, root: result.root, cwd, filesScanned: result.filesScanned });
    sarifFile = path.resolve(cwd, cfg.sarifFile);
    writeFileEnsured(sarifFile, JSON.stringify(sarif, null, 2) + "\n");
  }
  const sarifRel = sarifFile ? path.relative(cwd, sarifFile).split(path.sep).join("/") || path.basename(sarifFile) : "";

  setOutput("total-findings", findings.length, env);
  setOutput("high-count", counts.high, env);
  setOutput("medium-count", counts.medium, env);
  setOutput("low-count", counts.low, env);
  setOutput("files-scanned", result.filesScanned, env);
  setOutput("sarif-file", sarifRel, env);
  setOutput("passed", passed ? "true" : "false", env);

  const summary = buildSummary({ cfg, result, counts, passed });
  appendSummary(summary, env);
  process.stdout.write("\n" + summary.replace(/<\/?sub>/g, "").replace(/<\/?code>/g, "") + "\n");

  let emitted = 0;
  for (const f of findings) {
    if (emitted >= 100) break;
    const kind = f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "notice";
    const fileRel = path.relative(cwd, path.resolve(result.root, f.file)).split(path.sep).join("/");
    annotate(kind, f.ruleId + " " + safeText(f.message), { file: fileRel, line: f.line, col: f.column, title: TOOL_DISPLAY + ": " + f.name });
    emitted++;
  }

  if (failed) {
    annotate("error", TOOL_DISPLAY + " failed: " + findings.length + " finding(s) (" + counts.high + " high, " + counts.medium + " medium, " + counts.low + " low), fail-on=" + cfg.failOn + ".");
    return 1;
  }
  process.stdout.write("✅ " + TOOL_DISPLAY + " passed: " + result.filesScanned + " file(s), " + findings.length + " finding(s) below fail-on=" + cfg.failOn + ".\n");
  return 0;
}

module.exports = { run, readConfig, scanTarget, buildSummary, breaches, countBySeverity, parseIgnoreRules, parseBool, VERSION, OUTPUTS };

const isEntry = typeof require !== "undefined" && typeof module !== "undefined" && require.main === module;
if (isEntry) {
  run().then(
    (c) => { process.exitCode = c; },
    (err) => {
      annotate("error", "Unexpected error: " + (err && err.stack ? err.stack : err));
      process.exitCode = 1;
    },
  );
}
