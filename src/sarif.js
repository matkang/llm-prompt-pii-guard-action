"use strict";
/** SARIF 2.1.0 writer. Messages are already redacted by rules.js; no source snippets are embedded. */
const path = require("node:path");
const { RULES, VERSION } = require("./rules.js");

const TOOL_DISPLAY = "LLM Prompt, RAG PII & Trojan-Source Security Guard";
const TOOL_NAME = "llm-prompt-pii-guard";
const INFO_URI = "https://github.com/matkang/llm-prompt-pii-guard-action";
const SCORE = { high: "8.0", medium: "5.5", low: "3.0" };
const LEVEL = { high: "error", medium: "warning", low: "note" };

function uriFor(file, root, cwd) {
  const abs = path.resolve(root, file);
  const rel = path.relative(cwd, abs);
  const out = rel && !rel.startsWith("..") ? rel : abs;
  return out.split(path.sep).join("/").split("/").map(encodeURIComponent).join("/");
}

const pascal = (s) => s.split(/[^A-Za-z0-9]+/).filter(Boolean).map((w) => w[0].toUpperCase() + w.slice(1)).join("");

/** findings: [{ ...finding, file }], file relative to root. */
function buildSarif({ findings, root, cwd = process.cwd(), filesScanned = 0 }) {
  const rules = RULES.map((r) => ({
    id: r.ruleId,
    name: pascal(r.name),
    shortDescription: { text: r.name },
    fullDescription: { text: r.description },
    help: { text: r.name + ". " + r.fix, markdown: "**" + r.name + "** (" + r.ruleId + ")\n\n" + r.description + "\n\n**Remediation:** " + r.fix },
    helpUri: INFO_URI + "#rules",
    defaultConfiguration: { level: LEVEL[r.severity] },
    properties: {
      tags: ["security", "llm", "prompt-security", "rag", r.category.replace(/_/g, "-"), r.severity],
      precision: "high",
      "security-severity": SCORE[r.severity],
      severity: r.severity,
      category: r.category,
      engineRule: r.key,
    },
  }));
  const results = findings.map((f) => ({
    ruleId: f.ruleId,
    ruleIndex: RULES.findIndex((r) => r.ruleId === f.ruleId),
    level: LEVEL[f.severity],
    message: { text: f.message },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: uriFor(f.file, root, cwd), uriBaseId: "%SRCROOT%" },
        region: {
          startLine: Math.max(1, f.line || 1),
          startColumn: Math.max(1, f.column || 1),
          endLine: Math.max(1, f.endLine || f.line || 1),
          endColumn: Math.max(1, f.endColumn || 1),
        },
      },
    }],
    partialFingerprints: { "llmPromptGuard/v1": f.ruleId + "|" + f.file + "|" + f.line + "|" + f.column },
    properties: { severity: f.severity, category: f.category, redacted: true },
  }));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: TOOL_NAME, fullName: TOOL_DISPLAY, informationUri: INFO_URI, semanticVersion: VERSION, version: VERSION, rules } },
      columnKind: "unicodeCodePoints",
      invocations: [{ executionSuccessful: true }],
      results,
      properties: { filesScanned },
    }],
  };
}

module.exports = { buildSarif, uriFor, TOOL_DISPLAY, TOOL_NAME, INFO_URI };
