"use strict";
/** Recursive discovery of prompt templates, RAG documents and AI instruction files. */
const fs = require("node:fs");
const path = require("node:path");

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", "vendor"]);
const MAX_BYTES = 20 * 1024 * 1024;
const EXTENSIONS = new Set([".md", ".markdown", ".txt", ".prompt", ".json", ".yaml", ".yml"]);
const SPECIAL_NAMES = new Set([".cursorrules", ".windsurfrules", "agents.md", "claude.md", "skill.md", "gemini.md"]);

function escapeRe(s) { return s.replace(/[|\\{}()[\]^$+?.]/g, "\\$&"); }

/** Convert a glob to a RegExp. Supports **, *, ?, and trailing '/' meaning a directory. */
function globToRegExp(glob) {
  let g = String(glob).trim().replace(/\\/g, "/").replace(/^\.\//, "").replace(/^\//, "");
  if (!g) return null;
  let dirOnly = false;
  if (g.endsWith("/")) { g = g.slice(0, -1); dirOnly = true; }
  let re = "";
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === "*") {
      if (g[i + 1] === "*") {
        i++;
        if (g[i + 1] === "/") { i++; re += "(?:.*/)?"; }
        else re += ".*";
      } else re += "[^/]*";
    } else if (c === "?") re += "[^/]";
    else re += escapeRe(c);
  }
  const hasSlash = g.includes("/");
  const prefix = hasSlash ? "^" : "^(?:.*/)?";
  return new RegExp(prefix + re + (dirOnly ? "(?:/.*)?$" : "(?:/.*)?$"), "");
}

function parseList(raw) {
  return String(raw || "").split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
}

function parseExcludes(raw) {
  return parseList(raw).map(globToRegExp).filter(Boolean);
}

function isExcluded(rel, excludes) {
  const r = rel.split(path.sep).join("/");
  return excludes.some((re) => re.test(r));
}

/** .md .markdown .txt .prompt .json .yaml .yml, plus .cursorrules, AGENTS.md, CLAUDE.md, SKILL.md. */
function isPromptName(name) {
  const lower = String(name).toLowerCase();
  if (SPECIAL_NAMES.has(lower)) return true;
  return EXTENSIONS.has(path.extname(lower));
}

function readTextSafe(file) {
  try {
    const st = fs.statSync(file);
    if (!st.isFile() || st.size > MAX_BYTES) return null;
    const buf = fs.readFileSync(file);
    if (buf.subarray(0, Math.min(buf.length, 8000)).includes(0)) return null;
    // Keep a leading BOM (U+FEFF) in place so offsets stay stable; the guard reports it only when it is not a BOM.
    return buf.toString("utf8");
  } catch {
    return null;
  }
}

/**
 * Walk target. Returns { root, files: [{ rel, abs }] }.
 * A file target is always scanned (even with an unusual extension).
 */
function discover(target, { excludes = [] } = {}) {
  const st = fs.statSync(target);
  const files = [];
  if (st.isFile()) {
    const root = path.dirname(target);
    const rel = path.basename(target);
    if (!isExcluded(rel, excludes)) files.push({ rel, abs: target });
    return { root, files };
  }
  const root = target;
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of ents) {
      const abs = path.join(dir, e.name);
      const rel = path.relative(root, abs).split(path.sep).join("/");
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        if (isExcluded(rel + "/", excludes) || isExcluded(rel, excludes)) continue;
        stack.push(abs);
      } else if (e.isFile()) {
        if (!isPromptName(e.name)) continue;
        if (isExcluded(rel, excludes)) continue;
        files.push({ rel, abs });
      }
    }
  }
  files.sort((a, b) => a.rel.localeCompare(b.rel));
  return { root, files };
}

module.exports = { discover, readTextSafe, isPromptName, globToRegExp, parseExcludes, parseList, isExcluded, SKIP_DIRS };
