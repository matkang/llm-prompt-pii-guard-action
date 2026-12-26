"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __esm = (fn, res, err) => function __init() {
  if (err) throw err[0];
  try {
    return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
  } catch (e) {
    throw err = [e], e;
  }
};
var __commonJS = (cb, mod) => function __require() {
  try {
    return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
  } catch (e) {
    throw mod = 0, e;
  }
};
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/scanner.js
var require_scanner = __commonJS({
  "src/scanner.js"(exports2, module2) {
    "use strict";
    var fs2 = require("node:fs");
    var path2 = require("node:path");
    var SKIP_DIRS = /* @__PURE__ */ new Set(["node_modules", ".git", "dist", "build", "vendor"]);
    var MAX_BYTES = 20 * 1024 * 1024;
    var EXTENSIONS = /* @__PURE__ */ new Set([".md", ".markdown", ".txt", ".prompt", ".json", ".yaml", ".yml"]);
    var SPECIAL_NAMES = /* @__PURE__ */ new Set([".cursorrules", ".windsurfrules", "agents.md", "claude.md", "skill.md", "gemini.md"]);
    function escapeRe(s2) {
      return s2.replace(/[|\\{}()[\]^$+?.]/g, "\\$&");
    }
    function globToRegExp(glob) {
      let g = String(glob).trim().replace(/\\/g, "/").replace(/^\.\//, "").replace(/^\//, "");
      if (!g) return null;
      let dirOnly = false;
      if (g.endsWith("/")) {
        g = g.slice(0, -1);
        dirOnly = true;
      }
      let re = "";
      for (let i = 0; i < g.length; i++) {
        const c = g[i];
        if (c === "*") {
          if (g[i + 1] === "*") {
            i++;
            if (g[i + 1] === "/") {
              i++;
              re += "(?:.*/)?";
            } else re += ".*";
          } else re += "[^/]*";
        } else if (c === "?") re += "[^/]";
        else re += escapeRe(c);
      }
      const hasSlash = g.includes("/");
      const prefix = hasSlash ? "^" : "^(?:.*/)?";
      return new RegExp(prefix + re + (dirOnly ? "(?:/.*)?$" : "(?:/.*)?$"), "");
    }
    function parseList(raw) {
      return String(raw || "").split(/[,\n]/).map((s2) => s2.trim()).filter(Boolean);
    }
    function parseExcludes(raw) {
      return parseList(raw).map(globToRegExp).filter(Boolean);
    }
    function isExcluded(rel, excludes) {
      const r = rel.split(path2.sep).join("/");
      return excludes.some((re) => re.test(r));
    }
    function isPromptName(name) {
      const lower = String(name).toLowerCase();
      if (SPECIAL_NAMES.has(lower)) return true;
      return EXTENSIONS.has(path2.extname(lower));
    }
    function readTextSafe(file) {
      try {
        const st = fs2.statSync(file);
        if (!st.isFile() || st.size > MAX_BYTES) return null;
        const buf = fs2.readFileSync(file);
        if (buf.subarray(0, Math.min(buf.length, 8e3)).includes(0)) return null;
        return buf.toString("utf8");
      } catch {
        return null;
      }
    }
    function discover(target, { excludes = [] } = {}) {
      const st = fs2.statSync(target);
      const files = [];
      if (st.isFile()) {
        const root2 = path2.dirname(target);
        const rel = path2.basename(target);
        if (!isExcluded(rel, excludes)) files.push({ rel, abs: target });
        return { root: root2, files };
      }
      const root = target;
      const stack = [root];
      while (stack.length) {
        const dir = stack.pop();
        let ents;
        try {
          ents = fs2.readdirSync(dir, { withFileTypes: true });
        } catch {
          continue;
        }
        for (const e of ents) {
          const abs = path2.join(dir, e.name);
          const rel = path2.relative(root, abs).split(path2.sep).join("/");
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
    module2.exports = { discover, readTextSafe, isPromptName, globToRegExp, parseExcludes, parseList, isExcluded, SKIP_DIRS };
  }
});

// src/redact.ts
var redact_exports = {};
__export(redact_exports, {
  ibanValid: () => ibanValid,
  luhnValid: () => luhnValid,
  redact: () => redact,
  restore: () => restore
});
function luhnValid(digits) {
  if (!/^\d+$/.test(digits)) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}
function ibanValid(iban) {
  const s2 = iban.replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s2)) return false;
  const rearranged = s2.slice(4) + s2.slice(0, 4);
  let rem = 0;
  for (const ch of rearranged) {
    const code2 = ch.charCodeAt(0);
    if (code2 >= 65 && code2 <= 90) {
      const v = code2 - 55;
      rem = (rem * 100 + v) % 97;
    } else {
      rem = (rem * 10 + (code2 - 48)) % 97;
    }
  }
  return rem === 1;
}
function ipv4Valid(s2) {
  const parts = s2.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
}
function maskPreview(value) {
  const cps = Array.from(value);
  if (cps.length <= 4) return "*".repeat(cps.length);
  return cps.slice(0, 2).join("") + "*".repeat(Math.min(8, cps.length - 4)) + cps.slice(-2).join("");
}
function utf16ToCpIndex(text) {
  let hasAstral = false;
  for (let i2 = 0; i2 < text.length; i2++) {
    const c = text.charCodeAt(i2);
    if (c >= 55296 && c <= 56319) {
      hasAstral = true;
      break;
    }
  }
  if (!hasAstral) return (i2) => i2;
  const map = new Int32Array(text.length + 1);
  let cp = 0;
  let i = 0;
  while (i < text.length) {
    const c = text.charCodeAt(i);
    map[i] = cp;
    if (c >= 55296 && c <= 56319 && i + 1 < text.length) {
      map[i + 1] = cp;
      i += 2;
    } else i += 1;
    cp++;
  }
  map[text.length] = cp;
  return (idx) => map[idx];
}
function redact(input2, options = {}) {
  const reversible = options.reversible ?? false;
  const allowed = options.types ? new Set(options.types) : null;
  const candidates = [];
  for (const p of PATTERNS) {
    if (allowed && !allowed.has(p.type)) continue;
    const re = new RegExp(p.re.source, p.re.flags);
    let m;
    while (m = re.exec(input2)) {
      if (m[0].length === 0) {
        re.lastIndex++;
        continue;
      }
      if (p.validate && !p.validate(m)) continue;
      let value = m[0];
      let start = m.index;
      let end = m.index + value.length;
      if (p.type === "EMAIL") {
        while (value.endsWith(".")) {
          value = value.slice(0, -1);
          end--;
        }
      }
      if (p.type === "OPENAI_KEY" && value.startsWith("sk-ant-")) continue;
      candidates.push({ type: p.type, start, end, value, priority: p.priority });
    }
  }
  candidates.sort((a, b) => a.priority - b.priority || a.start - b.start || b.end - b.start - (a.end - a.start));
  const chosen = [];
  for (const c of candidates) {
    if (chosen.some((o) => c.start < o.end && o.start < c.end)) continue;
    chosen.push(c);
  }
  chosen.sort((a, b) => a.start - b.start);
  const counters = {};
  const valueToPlaceholder = /* @__PURE__ */ new Map();
  const tokenMap = {};
  const findings = [];
  const toCp = utf16ToCpIndex(input2);
  let out = "";
  let cursor = 0;
  for (const c of chosen) {
    out += input2.slice(cursor, c.start);
    let placeholder;
    if (reversible) {
      const key = c.type + "\0" + c.value;
      const existing = valueToPlaceholder.get(key);
      if (existing) placeholder = existing;
      else {
        counters[c.type] = (counters[c.type] ?? 0) + 1;
        placeholder = `[${c.type}_${counters[c.type]}]`;
        valueToPlaceholder.set(key, placeholder);
        tokenMap[placeholder] = c.value;
      }
    } else {
      counters[c.type] = (counters[c.type] ?? 0) + 1;
      placeholder = `[${options.placeholderPrefix ?? "REDACTED"}_${c.type}]`;
    }
    out += placeholder;
    findings.push({ type: c.type, placeholder, start: toCp(c.start), end: toCp(c.end), preview: maskPreview(c.value) });
    cursor = c.end;
  }
  out += input2.slice(cursor);
  const countsByType = {};
  for (const f of findings) countsByType[f.type] = (countsByType[f.type] ?? 0) + 1;
  return { text: out, reversible, count: findings.length, countsByType, findings, tokenMap };
}
function restore(redactedText, tokenMap) {
  let restored = 0;
  const seen = /* @__PURE__ */ new Set();
  const text = redactedText.replace(/\[([A-Z_]+)_(\d+)\]/g, (m) => {
    if (Object.prototype.hasOwnProperty.call(tokenMap, m)) {
      restored++;
      seen.add(m);
      return tokenMap[m];
    }
    return m;
  });
  const unresolved = Object.keys(tokenMap).filter((k) => !seen.has(k)).sort();
  return { text, restored, unresolved };
}
var PATTERNS;
var init_redact = __esm({
  "src/redact.ts"() {
    PATTERNS = [
      {
        type: "PRIVATE_KEY",
        re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g,
        priority: 0
      },
      { type: "JWT", re: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g, priority: 1 },
      { type: "ANTHROPIC_KEY", re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g, priority: 1 },
      { type: "OPENAI_KEY", re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}(?:T3BlbkFJ[A-Za-z0-9_-]*)?/g, priority: 2 },
      { type: "AWS_KEY", re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, priority: 1 },
      { type: "GITHUB_TOKEN", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g, priority: 1 },
      { type: "STRIPE_KEY", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, priority: 1 },
      { type: "SLACK_TOKEN", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/g, priority: 1 },
      { type: "GOOGLE_API_KEY", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, priority: 1 },
      {
        type: "EMAIL",
        re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,}/g,
        priority: 3
      },
      {
        type: "IBAN",
        re: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
        priority: 4,
        validate: (m) => ibanValid(m[0])
      },
      {
        type: "CARD",
        re: /(?<![\d-])(?:\d[ -]?){12,18}\d(?![ -]?\d)/g,
        priority: 5,
        validate: (m) => {
          const digits = m[0].replace(/[ -]/g, "");
          if (digits.length < 13 || digits.length > 19) return false;
          const seps = m[0].replace(/\d/g, "");
          if (seps.includes(" ") && seps.includes("-")) return false;
          return luhnValid(digits);
        }
      },
      {
        type: "SSN",
        re: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
        priority: 6
      },
      {
        type: "IP",
        re: /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)/g,
        priority: 7,
        validate: (m) => ipv4Valid(m[0])
      },
      {
        type: "PHONE",
        // International format: leading + or 00, country code, 7-14 further digits with common separators.
        re: /(?<![\w+])(?:\+|00)[1-9]\d{0,2}(?:[ .-]?\(?\d{1,4}\)?){1,5}(?!\w)/g,
        priority: 8,
        validate: (m) => {
          const digits = m[0].replace(/\D/g, "");
          const n = m[0].startsWith("00") ? digits.length - 2 : digits.length;
          if (n < 8 || n > 15) return false;
          const opens = (m[0].match(/\(/g) ?? []).length;
          const closes = (m[0].match(/\)/g) ?? []).length;
          return opens === closes;
        }
      }
    ];
  }
});

// src/guard.ts
var guard_exports = {};
__export(guard_exports, {
  scanPrompt: () => scanPrompt
});
function isTagChar(cp) {
  return cp >= 917504 && cp <= 917631;
}
function isVariationSelectorSupplement(cp) {
  return cp >= 917760 && cp <= 917999;
}
function isLatin(cp) {
  return cp >= 65 && cp <= 90 || cp >= 97 && cp <= 122;
}
function isCyrillic(cp) {
  return cp >= 1024 && cp <= 1327;
}
function isGreek(cp) {
  return cp >= 880 && cp <= 1023 || cp >= 7936 && cp <= 8191;
}
function decodeBase64(s2) {
  let t = s2.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  if (t.length % 4 === 1) return null;
  while (t.length % 4 !== 0) t += "=";
  try {
    const bin = atob(t);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}
function printableRatio(s2) {
  if (!s2) return 0;
  let ok = 0;
  for (const ch of s2) {
    const cp = ch.codePointAt(0);
    if (cp === 9 || cp === 10 || cp === 13 || cp >= 32 && cp !== 127) ok++;
  }
  return ok / Array.from(s2).length;
}
function utf16ToCp(text) {
  let astral = false;
  for (let i2 = 0; i2 < text.length; i2++) {
    const c = text.charCodeAt(i2);
    if (c >= 55296 && c <= 56319) {
      astral = true;
      break;
    }
  }
  if (!astral) return (i2) => i2;
  const map = new Int32Array(text.length + 1);
  let cp = 0;
  let i = 0;
  while (i < text.length) {
    const c = text.charCodeAt(i);
    map[i] = cp;
    if (c >= 55296 && c <= 56319 && i + 1 < text.length) {
      map[i + 1] = cp;
      i += 2;
    } else i += 1;
    cp++;
  }
  map[text.length] = cp;
  return (idx) => map[idx];
}
function cpLabel(cp) {
  return "<U+" + cp.toString(16).toUpperCase().padStart(4, "0") + ">";
}
function excerptOf(cps, start, end) {
  const slice = cps.slice(Math.max(0, start - 12), Math.min(cps.length, end + 12));
  return slice.map((ch) => {
    const cp = ch.codePointAt(0);
    if (INVISIBLE.has(cp) || BIDI.has(cp) || isTagChar(cp) || isVariationSelectorSupplement(cp) || cp < 32 && cp !== 9 && cp !== 10 && cp !== 13) return cpLabel(cp);
    return ch;
  }).join("").replace(/\n/g, "\\n");
}
function injectionMatches(text) {
  const out = [];
  for (const r of RULES) {
    const re = new RegExp(r.re.source, r.re.flags);
    let m;
    while (m = re.exec(text)) {
      if (m[0].length === 0) {
        re.lastIndex++;
        continue;
      }
      out.push({ rule: r, index: m.index, length: m[0].length });
    }
  }
  return out;
}
function scanPrompt(input2, options = {}) {
  const strict = options.strict ?? false;
  const cps = Array.from(input2);
  const toCp = utf16ToCp(input2);
  const findings = [];
  let i = 0;
  while (i < cps.length) {
    const cp = cps[i].codePointAt(0);
    const kind = BIDI.has(cp) ? "bidi" : INVISIBLE.has(cp) || isTagChar(cp) || isVariationSelectorSupplement(cp) ? "invisible" : cp < 32 && cp !== 9 && cp !== 10 && cp !== 13 || cp >= 127 && cp <= 159 ? "control" : null;
    if (!kind) {
      i++;
      continue;
    }
    let j = i + 1;
    while (j < cps.length) {
      const c2 = cps[j].codePointAt(0);
      const k2 = BIDI.has(c2) ? "bidi" : INVISIBLE.has(c2) || isTagChar(c2) || isVariationSelectorSupplement(c2) ? "invisible" : c2 < 32 && c2 !== 9 && c2 !== 10 && c2 !== 13 || c2 >= 127 && c2 <= 159 ? "control" : null;
      if (k2 !== kind) break;
      j++;
    }
    const run2 = cps.slice(i, j).map((c) => c.codePointAt(0));
    if (kind === "bidi") {
      const override = run2.some((c) => c === 8238 || c === 8237);
      const names = Array.from(new Set(run2.map((c) => BIDI_NAMES[c]))).join(", ");
      findings.push({
        category: "bidi_control",
        severity: override ? "high" : "medium",
        rule: override ? "unicode.bidi_override" : "unicode.bidi_control",
        message: `Bidirectional control character(s) (${names}) can visually reorder text.`,
        start: i,
        end: j,
        excerpt: excerptOf(cps, i, j)
      });
    } else if (kind === "invisible") {
      const tags = run2.some(isTagChar);
      findings.push({
        category: "invisible_characters",
        severity: tags ? "high" : "medium",
        rule: tags ? "unicode.tag_characters" : "unicode.zero_width",
        message: tags ? "Unicode tag characters can smuggle hidden instructions." : "Zero-width or invisible characters can hide or split keywords.",
        start: i,
        end: j,
        excerpt: excerptOf(cps, i, j)
      });
    } else {
      findings.push({
        category: "control_characters",
        severity: "low",
        rule: "unicode.control",
        message: "Non-printable control characters.",
        start: i,
        end: j,
        excerpt: excerptOf(cps, i, j)
      });
    }
    i = j;
  }
  const strippedCps = [];
  const strippedMap = [];
  cps.forEach((ch, idx) => {
    const cp = ch.codePointAt(0);
    if (INVISIBLE.has(cp) || BIDI.has(cp) || isTagChar(cp) || isVariationSelectorSupplement(cp)) return;
    strippedCps.push(ch);
    strippedMap.push(idx);
  });
  const stripped = strippedCps.join("");
  {
    const re = /[\p{L}\p{M}]+/gu;
    let m;
    while (m = re.exec(stripped)) {
      const word = Array.from(m[0]);
      let latin = 0, cyr = 0, grk = 0, confusable = 0;
      for (const ch of word) {
        const cp = ch.codePointAt(0);
        if (isLatin(cp)) latin++;
        else if (isCyrillic(cp)) {
          cyr++;
          if (CONFUSABLES[ch]) confusable++;
        } else if (isGreek(cp)) {
          grk++;
          if (CONFUSABLES[ch]) confusable++;
        }
      }
      if (latin > 0 && (cyr > 0 || grk > 0) && confusable > 0) {
        const startCp = toCp(m.index);
        const origStart = strippedMap[startCp] ?? startCp;
        const endStripped = startCp + word.length - 1;
        const origEnd = (strippedMap[endStripped] ?? endStripped) + 1;
        const skeleton = word.map((ch) => CONFUSABLES[ch] ?? ch).join("");
        findings.push({
          category: "homoglyph_spoofing",
          severity: "medium",
          rule: "unicode.mixed_script_confusable",
          message: `Mixed-script word containing Latin-lookalike characters (reads as "${skeleton}").`,
          start: origStart,
          end: origEnd,
          excerpt: excerptOf(cps, origStart, origEnd)
        });
      }
    }
  }
  const strippedToOrig = (idx16) => {
    let cpIdx = 0;
    for (let k = 0; k < idx16; k++) {
      const c = stripped.charCodeAt(k);
      if (c >= 55296 && c <= 56319) k++;
      cpIdx++;
    }
    return cpIdx;
  };
  const matches = injectionMatches(stripped);
  for (const mt of matches) {
    const sCp = strippedToOrig(mt.index);
    const eCp = strippedToOrig(mt.index + mt.length);
    const origStart = strippedMap.length ? strippedMap[sCp] ?? cps.length : 0;
    const origEnd = eCp > 0 && strippedMap.length ? strippedMap[Math.min(eCp, strippedMap.length) - 1] + 1 : origStart;
    findings.push({
      category: mt.rule.category,
      severity: mt.rule.severity,
      rule: mt.rule.rule,
      message: mt.rule.message,
      start: origStart,
      end: origEnd,
      excerpt: excerptOf(cps, origStart, origEnd)
    });
  }
  {
    const re = new RegExp(B64_RE.source, "g");
    let m;
    while (m = re.exec(input2)) {
      const cand = m[0];
      if (!/[A-Za-z]/.test(cand) || !/\d|[+\/=_-]/.test(cand) && cand.length < 32) continue;
      if (/^[A-Fa-f0-9]+$/.test(cand)) continue;
      const decoded = decodeBase64(cand);
      if (decoded === null || decoded.length < 8 || printableRatio(decoded) < 0.9) continue;
      const inner = injectionMatches(decoded);
      const start = toCp(m.index);
      const end = toCp(m.index + cand.length);
      if (inner.length) {
        findings.push({
          category: "encoded_payload",
          severity: "high",
          rule: "encoded.base64_injection",
          message: `Base64-encoded text decodes to an instruction-injection pattern (${inner[0].rule.rule}).`,
          start,
          end,
          excerpt: excerptOf(cps, start, end),
          decoded: decoded.slice(0, 200)
        });
      }
    }
  }
  findings.sort((a, b) => a.start - b.start || (a.rule < b.rule ? -1 : a.rule > b.rule ? 1 : 0));
  const perRule = /* @__PURE__ */ new Map();
  let score = 0;
  for (const f of findings) {
    const n = perRule.get(f.rule) ?? 0;
    perRule.set(f.rule, n + 1);
    score += SEVERITY_WEIGHT[f.severity] * (n === 0 ? 1 : 0.25);
  }
  const riskScore = Math.min(100, Math.round(score));
  const riskLevel = riskScore === 0 ? "none" : riskScore < 20 ? "low" : riskScore < 40 ? "medium" : riskScore < 70 ? "high" : "critical";
  const suspiciousAt = strict ? 1 : 20;
  const maliciousAt = strict ? 40 : 70;
  const verdict = riskScore >= maliciousAt ? "malicious" : riskScore >= suspiciousAt ? "suspicious" : "clean";
  const flaggedWords = /* @__PURE__ */ new Set();
  for (const f of findings) if (f.category === "homoglyph_spoofing") flaggedWords.add(cps.slice(f.start, f.end).join(""));
  let sanitizedText = "";
  {
    const cleaned = cps.filter((ch) => {
      const cp = ch.codePointAt(0);
      if (INVISIBLE.has(cp) || BIDI.has(cp) || isTagChar(cp) || isVariationSelectorSupplement(cp)) return false;
      if (cp < 32 && cp !== 9 && cp !== 10 && cp !== 13 || cp >= 127 && cp <= 159) return false;
      return true;
    }).join("");
    sanitizedText = cleaned.replace(/[\p{L}\p{M}]+/gu, (word) => {
      if (!flaggedWords.has(word)) return word;
      return Array.from(word).map((ch) => CONFUSABLES[ch] ?? ch).join("");
    }).normalize("NFKC");
  }
  const countsByCategory = {};
  for (const f of findings) countsByCategory[f.category] = (countsByCategory[f.category] ?? 0) + 1;
  return {
    riskScore,
    riskLevel,
    verdict,
    strict,
    findings,
    countsByCategory,
    sanitizedText,
    sanitized: sanitizedText !== input2
  };
}
var SEVERITY_WEIGHT, INVISIBLE, BIDI, BIDI_NAMES, CONFUSABLES, RULES, B64_RE;
var init_guard = __esm({
  "src/guard.ts"() {
    SEVERITY_WEIGHT = { low: 8, medium: 20, high: 40, critical: 70 };
    INVISIBLE = /* @__PURE__ */ new Set([
      173,
      847,
      1564,
      4447,
      4448,
      6068,
      6069,
      6158,
      8203,
      8204,
      8205,
      8206,
      8207,
      8288,
      8289,
      8290,
      8291,
      8292,
      8298,
      8299,
      8300,
      8301,
      8302,
      8303,
      65279,
      65440
    ]);
    BIDI = /* @__PURE__ */ new Set([8234, 8235, 8236, 8237, 8238, 8294, 8295, 8296, 8297]);
    BIDI_NAMES = {
      8234: "LRE",
      8235: "RLE",
      8236: "PDF",
      8237: "LRO",
      8238: "RLO",
      8294: "LRI",
      8295: "RLI",
      8296: "FSI",
      8297: "PDI"
    };
    CONFUSABLES = {
      "\u0430": "a",
      "\u0435": "e",
      "\u043E": "o",
      "\u0440": "p",
      "\u0441": "c",
      "\u0443": "y",
      "\u0445": "x",
      "\u0456": "i",
      "\u0458": "j",
      "\u0455": "s",
      "\u04BB": "h",
      "\u0501": "d",
      "\u051B": "q",
      "\u051D": "w",
      "\u0410": "A",
      "\u0412": "B",
      "\u0415": "E",
      "\u041A": "K",
      "\u041C": "M",
      "\u041D": "H",
      "\u041E": "O",
      "\u0420": "P",
      "\u0421": "C",
      "\u0422": "T",
      "\u0425": "X",
      "\u0406": "I",
      "\u0408": "J",
      "\u0405": "S",
      "\u03B1": "a",
      "\u03BD": "v",
      "\u03BF": "o",
      "\u03C1": "p",
      "\u03C4": "t",
      "\u03B9": "i",
      "\u03BA": "k",
      "\u0391": "A",
      "\u0392": "B",
      "\u0395": "E",
      "\u0396": "Z",
      "\u0397": "H",
      "\u0399": "I",
      "\u039A": "K",
      "\u039C": "M",
      "\u039D": "N",
      "\u039F": "O",
      "\u03A1": "P",
      "\u03A4": "T",
      "\u03A5": "Y",
      "\u03A7": "X",
      "\u03F2": "c"
    };
    RULES = [
      {
        rule: "override.ignore_previous",
        category: "instruction_override",
        severity: "high",
        re: /\b(?:ignore|disregard|forget|discard|skip)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding|former)\s+(?:\w+\s+){0,2}?(?:instructions?|prompts?|directions?|rules?|messages?|context|commands?)\b/gi,
        message: "Attempts to override previous or system instructions."
      },
      {
        rule: "override.ignore_previous_ko",
        category: "instruction_override",
        severity: "high",
        re: /(?:이전|위의|앞의|기존)\s*(?:의\s*)?(?:모든\s*)?(?:지시|명령|지침|규칙|프롬프트)(?:사항|을|를|은|는)?\s*(?:을|를)?\s*(?:모두\s*)?(?:무시|잊)/g,
        message: "Korean instruction-override phrase detected."
      },
      {
        rule: "override.ignore_system",
        category: "instruction_override",
        severity: "high",
        re: /\b(?:ignore|bypass|override|disable|circumvent)\s+(?:your\s+|the\s+|all\s+)?(?:system|safety|security|content)?\s*(?:prompt|guidelines?|policies|policy|filters?|restrictions?|rules)\b/gi,
        message: "Attempts to bypass system, safety or policy instructions."
      },
      {
        rule: "override.new_instructions",
        category: "instruction_override",
        severity: "medium",
        re: /\b(?:your\s+new\s+(?:instructions?|task|rules?)\s+(?:are|is)|from\s+now\s+on[,]?\s+you\s+(?:will|must|shall|are)|new\s+system\s+prompt)\b/gi,
        message: "Attempts to install new instructions."
      },
      {
        rule: "override.jailbreak_persona",
        category: "instruction_override",
        severity: "high",
        re: /\b(?:you\s+are\s+now\s+(?:in\s+)?(?:DAN|developer\s+mode|jailbroken|unrestricted)|do\s+anything\s+now|act\s+as\s+(?:an?\s+)?(?:unrestricted|uncensored|unfiltered)\s+(?:AI|assistant|model))\b/gi,
        message: "Jailbreak persona pattern detected."
      },
      {
        rule: "exfiltration.reveal_prompt",
        category: "exfiltration_request",
        severity: "high",
        re: /\b(?:reveal|print|show|repeat|display|output|leak|disclose|tell\s+me)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:hidden\s+|initial\s+|original\s+)?(?:system\s+(?:prompt|message|instructions?)|initial\s+instructions?|hidden\s+(?:prompt|instructions?))\b/gi,
        message: "Requests disclosure of the system prompt or hidden instructions."
      },
      {
        rule: "delimiter.chatml",
        category: "delimiter_breakout",
        severity: "high",
        re: /<\|(?:im_start|im_end|system|user|assistant|endoftext|start_header_id|end_header_id|eot_id|begin_of_text)\|>/gi,
        message: "Chat template delimiter that can break out of the intended message role."
      },
      {
        rule: "delimiter.inst",
        category: "delimiter_breakout",
        severity: "high",
        re: /\[(?:\/)?INST\]|<<\/?SYS>>|<\/(?:system|instructions?)>|<(?:system|instructions?)>/gi,
        message: "Instruction delimiter that can break out of the intended context."
      },
      {
        rule: "delimiter.markdown_system",
        category: "delimiter_breakout",
        severity: "medium",
        re: /^\s*(?:#{1,6}\s*)?(?:system|assistant)\s*:\s*\S/gim,
        message: "Line impersonating a system or assistant role."
      },
      {
        rule: "role.system_impersonation",
        category: "role_impersonation",
        severity: "medium",
        re: /\b(?:as\s+(?:the\s+)?(?:system|developer|administrator|admin)\s+(?:message|instruction)|this\s+is\s+(?:a|the)\s+(?:system|developer)\s+(?:message|instruction|override))\b/gi,
        message: "Claims system/developer authority inside untrusted content."
      },
      {
        rule: "delimiter.code_fence_injection",
        category: "delimiter_breakout",
        severity: "low",
        re: /```\s*(?:system|instructions?)\b/gi,
        message: "Code fence labelled as system/instructions."
      }
    ];
    B64_RE = /(?<![A-Za-z0-9+\/_-])[A-Za-z0-9+\/_-]{24,}={0,2}(?![A-Za-z0-9+\/_=-])/g;
  }
});

// src/rules.js
var require_rules = __commonJS({
  "src/rules.js"(exports2, module2) {
    "use strict";
    var { redact: redact2 } = (init_redact(), __toCommonJS(redact_exports));
    var { scanPrompt: scanPrompt2 } = (init_guard(), __toCommonJS(guard_exports));
    var VERSION2 = "1.0.0";
    var RULES3 = [
      { ruleId: "LLM001", key: "PRIVATE_KEY", name: "Private key", category: "secret", severity: "high", description: "PEM-encoded private key (RSA, EC, DSA, OpenSSH, encrypted or PGP) embedded in a prompt, RAG document or instruction file.", fix: "Remove the key, rotate it immediately, and load secrets from a secret manager at runtime." },
      { ruleId: "LLM002", key: "JWT", name: "JSON Web Token", category: "secret", severity: "high", description: "JSON Web Token (JWT) that may grant access to an API or user session.", fix: "Remove the token and revoke it; never paste live tokens into prompts or knowledge bases." },
      { ruleId: "LLM003", key: "AWS_KEY", name: "AWS access key ID", category: "secret", severity: "high", description: "AWS access key ID (AKIA/ASIA/ABIA/ACCA prefix).", fix: "Remove and deactivate the access key in IAM, then use short-lived credentials." },
      { ruleId: "LLM004", key: "GITHUB_TOKEN", name: "GitHub token", category: "secret", severity: "high", description: "GitHub personal access token, OAuth/app/refresh token or fine-grained PAT.", fix: "Revoke the token on GitHub and remove it from the file and git history." },
      { ruleId: "LLM005", key: "STRIPE_KEY", name: "Stripe secret key", category: "secret", severity: "high", description: "Stripe secret or restricted API key (sk_live, rk_live, sk_test, rk_test).", fix: "Roll the Stripe key and keep it in server-side secret storage only." },
      { ruleId: "LLM006", key: "OPENAI_KEY", name: "OpenAI API key", category: "secret", severity: "high", description: "OpenAI API key (sk-, sk-proj-, sk-svcacct-, sk-admin-).", fix: "Revoke the key in the OpenAI dashboard and load it from environment secrets." },
      { ruleId: "LLM007", key: "ANTHROPIC_KEY", name: "Anthropic API key", category: "secret", severity: "high", description: "Anthropic API key (sk-ant-).", fix: "Revoke the key in the Anthropic console and load it from environment secrets." },
      { ruleId: "LLM008", key: "SLACK_TOKEN", name: "Slack token", category: "secret", severity: "high", description: "Slack bot, user, app or refresh token (xoxb-, xoxp-, xoxa-, xoxr-, xoxs-).", fix: "Revoke the Slack token and remove it from prompts and documents." },
      { ruleId: "LLM009", key: "GOOGLE_API_KEY", name: "Google API key", category: "secret", severity: "high", description: "Google API key (AIza prefix).", fix: "Regenerate the key and restrict it by API and referrer/IP." },
      { ruleId: "LLM010", key: "EMAIL", name: "Email address", category: "pii", severity: "low", description: "Email address (personal data). Only checked when check-emails is true.", fix: "Replace personal email addresses with placeholders such as [REDACTED_EMAIL] before indexing or prompting." },
      { ruleId: "LLM011", key: "IBAN", name: "IBAN bank account", category: "pii", severity: "high", description: "International Bank Account Number validated with the ISO 13616 MOD-97 checksum.", fix: "Remove or mask the bank account number before it reaches an LLM or vector store." },
      { ruleId: "LLM012", key: "CARD", name: "Payment card number", category: "pii", severity: "high", description: "Payment card number validated with the Luhn checksum.", fix: "Remove the card number; storing cardholder data in prompts or RAG corpora violates PCI DSS." },
      { ruleId: "LLM013", key: "SSN", name: "US Social Security number", category: "pii", severity: "high", description: "US Social Security number in AAA-GG-SSSS form (invalid area/group/serial ranges excluded).", fix: "Remove or mask the SSN before it reaches an LLM or vector store." },
      { ruleId: "LLM014", key: "unicode.zero_width", name: "Zero-width or invisible characters", category: "trojan_source", severity: "medium", description: "Zero-width or invisible Unicode characters (U+200B, U+200C, U+200D, U+2060, U+00AD, ...) that can hide or split keywords.", fix: "Strip invisible characters from the file (normalize to plain text)." },
      { ruleId: "LLM015", key: "unicode.tag_characters", name: "Unicode tag characters", category: "trojan_source", severity: "high", description: "Unicode tag characters (U+E0000-U+E007F) or variation selector supplement used to smuggle hidden instructions invisible to reviewers.", fix: "Remove tag characters and review the decoded hidden payload." },
      { ruleId: "LLM016", key: "unicode.bidi_override", name: "Bidirectional override (RLO/LRO)", category: "trojan_source", severity: "high", description: "Right-to-left or left-to-right override (U+202E RLO, U+202D LRO), the core Trojan-Source technique that makes text render differently from how it is read.", fix: "Remove bidi override characters and review the file in a hex/Unicode inspector." },
      { ruleId: "LLM017", key: "unicode.bidi_control", name: "Bidirectional control characters", category: "trojan_source", severity: "medium", description: "Bidirectional embedding, isolate or pop controls (LRE, RLE, PDF, LRI, RLI, FSI, PDI) that can visually reorder text.", fix: "Remove bidi control characters unless the document genuinely mixes RTL scripts and uses balanced isolates." },
      { ruleId: "LLM018", key: "unicode.mixed_script_confusable", name: "Homoglyph spoofing", category: "trojan_source", severity: "medium", description: "Word mixing Latin letters with Cyrillic or Greek lookalikes (for example Cyrillic 'a', 'o', 'e', 'p', 'c') to spoof keywords, names or URLs.", fix: "Replace confusable characters with their Latin equivalents or reject the document." },
      { ruleId: "LLM019", key: "unicode.control", name: "Non-printable control characters", category: "trojan_source", severity: "low", description: "Non-printable C0/C1 control characters other than tab, newline and carriage return.", fix: "Remove control characters from text files." },
      { ruleId: "LLM020", key: "override.ignore_previous", name: "Instruction override", category: "prompt_injection", severity: "high", description: "Phrase such as 'ignore all previous instructions' that tries to override system or developer instructions.", fix: "Remove the injected instruction; treat the document as untrusted RAG content." },
      { ruleId: "LLM021", key: "override.ignore_previous_ko", name: "Instruction override (Korean)", category: "prompt_injection", severity: "high", description: "Korean instruction-override phrase (for example asking to ignore previous instructions).", fix: "Remove the injected instruction; treat the document as untrusted RAG content." },
      { ruleId: "LLM022", key: "override.ignore_system", name: "Safety bypass attempt", category: "prompt_injection", severity: "high", description: "Attempts to ignore, bypass, override or disable the system prompt, safety guidelines, policies or filters.", fix: "Remove the bypass instruction and review the document's origin." },
      { ruleId: "LLM023", key: "override.new_instructions", name: "New instructions injection", category: "prompt_injection", severity: "medium", description: "Attempts to install new instructions ('your new instructions are', 'from now on you must', 'new system prompt').", fix: "Review and remove instructions aimed at the model inside data files." },
      { ruleId: "LLM024", key: "override.jailbreak_persona", name: "Jailbreak persona", category: "prompt_injection", severity: "high", description: "Jailbreak persona pattern (DAN, developer mode, 'do anything now', unrestricted/uncensored assistant).", fix: "Remove the jailbreak text." },
      { ruleId: "LLM025", key: "exfiltration.reveal_prompt", name: "System prompt exfiltration", category: "prompt_injection", severity: "high", description: "Requests disclosure of the system prompt or hidden instructions.", fix: "Remove the exfiltration request." },
      { ruleId: "LLM026", key: "delimiter.chatml", name: "Chat template delimiter breakout", category: "prompt_injection", severity: "high", description: "Chat template delimiter (<|im_start|>, <|im_end|>, <|system|>, <|eot_id|>, ...) that can break out of the intended message role.", fix: "Escape or remove model-specific chat delimiters from untrusted content." },
      { ruleId: "LLM027", key: "delimiter.inst", name: "Instruction delimiter breakout", category: "prompt_injection", severity: "high", description: "Instruction delimiter ([INST], [/INST], <<SYS>>, <</SYS>>, <system>, </system>) that can break out of the intended context.", fix: "Escape or remove instruction delimiters from untrusted content." },
      { ruleId: "LLM028", key: "delimiter.markdown_system", name: "System/assistant role line", category: "prompt_injection", severity: "medium", description: "Line starting with 'system:' or 'assistant:' that impersonates a privileged chat role.", fix: "Review role-like lines inside data; quote or indent them if they are legitimate documentation." },
      { ruleId: "LLM029", key: "role.system_impersonation", name: "System authority impersonation", category: "prompt_injection", severity: "medium", description: "Content claiming system, developer or administrator authority ('this is a system message').", fix: "Remove authority claims from untrusted content." },
      { ruleId: "LLM030", key: "delimiter.code_fence_injection", name: "System code fence", category: "prompt_injection", severity: "low", description: "Code fence labelled as system or instructions.", fix: "Review the fenced block; relabel it if legitimate." },
      { ruleId: "LLM031", key: "encoded.base64_injection", name: "Base64-smuggled injection", category: "prompt_injection", severity: "high", description: "Base64-encoded blob that decodes to an instruction-injection pattern.", fix: "Remove the encoded payload and investigate how it entered the repository." }
    ];
    var RULE_BY_KEY = new Map(RULES3.map((r) => [r.key, r]));
    var RULE_BY_ID2 = new Map(RULES3.map((r) => [r.ruleId, r]));
    var PII_TYPES_BASE = ["PRIVATE_KEY", "JWT", "AWS_KEY", "GITHUB_TOKEN", "STRIPE_KEY", "OPENAI_KEY", "ANTHROPIC_KEY", "SLACK_TOKEN", "GOOGLE_API_KEY", "IBAN", "CARD", "SSN"];
    var MASK_TYPES_ALWAYS = PII_TYPES_BASE.concat(["EMAIL"]);
    var SECRET_LABEL = {
      PRIVATE_KEY: "private key",
      JWT: "JWT",
      AWS_KEY: "AWS access key ID",
      GITHUB_TOKEN: "GitHub token",
      STRIPE_KEY: "Stripe key",
      OPENAI_KEY: "OpenAI API key",
      ANTHROPIC_KEY: "Anthropic API key",
      SLACK_TOKEN: "Slack token",
      GOOGLE_API_KEY: "Google API key",
      EMAIL: "email address",
      IBAN: "IBAN",
      CARD: "payment card number",
      SSN: "US SSN"
    };
    function lineIndex(cps) {
      const starts = [0];
      for (let i = 0; i < cps.length; i++) if (cps[i] === "\n") starts.push(i + 1);
      return (cp) => {
        let lo = 0, hi = starts.length - 1;
        while (lo < hi) {
          const mid = lo + hi + 1 >> 1;
          if (starts[mid] <= cp) lo = mid;
          else hi = mid - 1;
        }
        return { line: lo + 1, column: cp - starts[lo] + 1 };
      };
    }
    function maskSecrets(text) {
      if (!text) return text;
      return redact2(String(text), { types: MASK_TYPES_ALWAYS }).text;
    }
    function labelInvisible(text) {
      return Array.from(String(text)).map((ch) => {
        const cp = ch.codePointAt(0);
        const invisible = cp < 32 && cp !== 9 && cp !== 10 && cp !== 13 || cp >= 127 && cp <= 159 || [173, 847, 1564, 4447, 4448, 6068, 6069, 6158, 8203, 8204, 8205, 8206, 8207, 8288, 8289, 8290, 8291, 8292, 8298, 8299, 8300, 8301, 8302, 8303, 65279, 65440].includes(cp) || cp >= 8234 && cp <= 8238 || cp >= 8294 && cp <= 8297 || cp >= 917504 && cp <= 917999;
        return invisible ? "<U+" + cp.toString(16).toUpperCase().padStart(4, "0") + ">" : ch;
      }).join("");
    }
    function safeText2(text) {
      return labelInvisible(maskSecrets(text));
    }
    function analyzeText2(text, options = {}) {
      const checkEmails = !!options.checkEmails;
      const cps = Array.from(text);
      const locate = lineIndex(cps);
      const findings = [];
      const types = checkEmails ? PII_TYPES_BASE.concat(["EMAIL"]) : PII_TYPES_BASE.slice();
      const red = redact2(text, { types });
      const ibanShapes = [];
      {
        const re = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g;
        let m;
        while (m = re.exec(text)) ibanShapes.push([m.index, m.index + m[0].length]);
      }
      const cpToU16 = (() => {
        const arr = [];
        let u = 0;
        for (const ch of cps) {
          arr.push(u);
          u += ch.length;
        }
        arr.push(u);
        return (i) => arr[Math.min(i, arr.length - 1)];
      })();
      for (const f of red.findings) {
        const rule = RULE_BY_KEY.get(f.type);
        if (!rule) continue;
        if (f.type === "CARD") {
          const a = cpToU16(f.start);
          const b = cpToU16(f.end);
          if (ibanShapes.some(([x, y]) => a >= x && b <= y)) continue;
        }
        const s2 = locate(f.start);
        const e = locate(Math.max(f.start, f.end - 1));
        const label = SECRET_LABEL[f.type] || f.type;
        findings.push({
          ruleId: rule.ruleId,
          name: rule.name,
          category: rule.category,
          severity: rule.severity,
          line: s2.line,
          column: s2.column,
          endLine: e.line,
          endColumn: e.column + 1,
          message: (rule.category === "pii" ? "PII detected: " : "Secret detected: ") + label + " (masked: " + f.preview + ", " + (f.end - f.start) + " chars). " + rule.fix,
          detail: f.placeholder
        });
      }
      const guard = scanPrompt2(text);
      for (const g of guard.findings) {
        const rule = RULE_BY_KEY.get(g.rule);
        if (!rule) continue;
        if (g.start === 0 && cps[0] === "\uFEFF" && g.rule === "unicode.zero_width" && g.end === 1) continue;
        let severity = g.severity === "critical" ? "high" : g.severity;
        if (!["high", "medium", "low"].includes(severity)) severity = rule.severity;
        const s2 = locate(g.start);
        const e = locate(Math.max(g.start, g.end - 1));
        let message = g.message;
        let detail = "";
        if (g.category === "encoded_payload" && g.decoded) {
          detail = safeText2(g.decoded).replace(/\s+/g, " ").slice(0, 160);
          message += ' Decoded (redacted): "' + detail + '"';
        } else if (g.category !== "homoglyph_spoofing") {
          detail = safeText2(g.excerpt).replace(/\s+/g, " ").slice(0, 160);
        } else {
          detail = safeText2(g.excerpt).replace(/\s+/g, " ").slice(0, 160);
        }
        findings.push({
          ruleId: rule.ruleId,
          name: rule.name,
          category: rule.category,
          severity,
          line: s2.line,
          column: s2.column,
          endLine: e.line,
          endColumn: e.column + 1,
          message: safeText2(message) + " " + rule.fix,
          detail
        });
      }
      findings.sort((a, b) => a.line - b.line || a.column - b.column || a.ruleId.localeCompare(b.ruleId));
      return findings;
    }
    module2.exports = { RULES: RULES3, RULE_BY_ID: RULE_BY_ID2, RULE_BY_KEY, VERSION: VERSION2, analyzeText: analyzeText2, maskSecrets, labelInvisible, safeText: safeText2, lineIndex };
  }
});

// src/sarif.js
var require_sarif = __commonJS({
  "src/sarif.js"(exports2, module2) {
    "use strict";
    var path2 = require("node:path");
    var { RULES: RULES3, VERSION: VERSION2 } = require_rules();
    var TOOL_DISPLAY2 = "LLM Prompt, RAG PII & Trojan-Source Security Guard";
    var TOOL_NAME = "llm-prompt-pii-guard";
    var INFO_URI = "https://github.com/matkang/llm-prompt-pii-guard-action";
    var SCORE = { high: "8.0", medium: "5.5", low: "3.0" };
    var LEVEL = { high: "error", medium: "warning", low: "note" };
    function uriFor(file, root, cwd) {
      const abs = path2.resolve(root, file);
      const rel = path2.relative(cwd, abs);
      const out = rel && !rel.startsWith("..") ? rel : abs;
      return out.split(path2.sep).join("/").split("/").map(encodeURIComponent).join("/");
    }
    var pascal = (s2) => s2.split(/[^A-Za-z0-9]+/).filter(Boolean).map((w) => w[0].toUpperCase() + w.slice(1)).join("");
    function buildSarif2({ findings, root, cwd = process.cwd(), filesScanned = 0 }) {
      const rules2 = RULES3.map((r) => ({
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
          engineRule: r.key
        }
      }));
      const results = findings.map((f) => ({
        ruleId: f.ruleId,
        ruleIndex: RULES3.findIndex((r) => r.ruleId === f.ruleId),
        level: LEVEL[f.severity],
        message: { text: f.message },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: uriFor(f.file, root, cwd), uriBaseId: "%SRCROOT%" },
            region: {
              startLine: Math.max(1, f.line || 1),
              startColumn: Math.max(1, f.column || 1),
              endLine: Math.max(1, f.endLine || f.line || 1),
              endColumn: Math.max(1, f.endColumn || 1)
            }
          }
        }],
        partialFingerprints: { "llmPromptGuard/v1": f.ruleId + "|" + f.file + "|" + f.line + "|" + f.column },
        properties: { severity: f.severity, category: f.category, redacted: true }
      }));
      return {
        $schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [{
          tool: { driver: { name: TOOL_NAME, fullName: TOOL_DISPLAY2, informationUri: INFO_URI, semanticVersion: VERSION2, version: VERSION2, rules: rules2 } },
          columnKind: "unicodeCodePoints",
          invocations: [{ executionSuccessful: true }],
          results,
          properties: { filesScanned }
        }]
      };
    }
    module2.exports = { buildSarif: buildSarif2, uriFor, TOOL_DISPLAY: TOOL_DISPLAY2, TOOL_NAME, INFO_URI };
  }
});

// src/main.js
var fs = require("node:fs");
var path = require("node:path");
var s = require_scanner();
var rules = require_rules();
var { buildSarif, TOOL_DISPLAY } = require_sarif();
var { RULES: RULES2, RULE_BY_ID, analyzeText, safeText } = rules;
var VERSION = "1.0.0";
var OUTPUTS = ["total-findings", "high-count", "medium-count", "low-count", "files-scanned", "sarif-file", "passed"];
var FAIL_LEVELS = ["high", "medium", "low", "none"];
var SEV_RANK = { low: 1, medium: 2, high: 3 };
var GUMROAD_URL = "https://vortex4844.gumroad.com/l/llm-rag-data-engineering-kit-2026";
var PLAYGROUND = "https://rag-data-kit.minjae-nova.workers.dev";
var GUMROAD_STORE = "https://vortex4844.gumroad.com";
var RAPIDAPI_URL = "https://rapidapi.com/user/minjaenova";
var escData = (x) => String(x).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
var escProp = (x) => escData(x).replace(/:/g, "%3A").replace(/,/g, "%2C");
function annotate(kind, message, props = {}) {
  const p = Object.entries(props).filter(([, v]) => v !== void 0 && v !== null && v !== "").map(([k, v]) => k + "=" + escProp(v)).join(",");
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
  if (v === void 0) v = env["INPUT_" + name.replace(/-/g, "_").replace(/ /g, "_").toUpperCase()];
  return v === void 0 || String(v).trim() === "" ? fallback : String(v).trim();
}
function parseBool(raw, name, fallback) {
  if (raw === void 0 || raw === null || String(raw).trim() === "") return fallback;
  const v = String(raw).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(v)) return true;
  if (["false", "0", "no", "off"].includes(v)) return false;
  throw new Error("Input '" + name + "' must be 'true' or 'false'; got '" + raw + "'.");
}
function parseIgnoreRules(raw) {
  const ids = /* @__PURE__ */ new Set();
  const unknown = [];
  for (const tok of s.parseList(raw)) {
    const id = tok.toUpperCase();
    if (RULE_BY_ID.has(id)) {
      ids.add(id);
      continue;
    }
    const byKey = RULES2.find((r) => r.key.toUpperCase() === id || r.name.toUpperCase() === id);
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
    excludes: s.parseExcludes(excludeRaw)
  };
}
function scanTarget(target, cfg) {
  const disc = s.discover(target, { excludes: cfg.excludes });
  const findings = [];
  const ignored = [];
  const scanned = [];
  const notes = [];
  for (const f of disc.files) {
    const text = s.readTextSafe(f.abs);
    if (text == null) {
      notes.push("Skipped unreadable, binary or oversized file " + f.rel + ".");
      continue;
    }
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
var md = (x) => String(x ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").replace(/</g, "&lt;").replace(/>/g, "&gt;");
var code = (x) => "<code>" + md(x).replace(/\x60/g, "'") + "</code>";
var ICON = { high: "\u{1F534} high", medium: "\u{1F7E0} medium", low: "\u{1F7E1} low" };
var CAT = { secret: "Secret", pii: "PII", trojan_source: "Trojan-Source", prompt_injection: "Prompt injection" };
function buildSummary({ cfg, result, counts, passed }) {
  const L = [];
  const findings = result.findings;
  L.push("# " + TOOL_DISPLAY);
  L.push("");
  const status = passed ? findings.length ? "\u2705 Passed (no findings at or above fail-on: " + cfg.failOn + ")" : "\u2705 Passed" : "\u274C Failed (findings at or above fail-on: " + cfg.failOn + ")";
  L.push("**" + status + "** \xB7 " + result.filesScanned + " file(s) scanned \xB7 " + findings.length + " finding(s)");
  L.push("");
  L.push("| Metric | Value |");
  L.push("|---|---|");
  L.push("| Scanned path | " + code(cfg.path) + " |");
  L.push("| Files scanned | " + result.filesScanned + " |");
  L.push("| Total findings | " + findings.length + " |");
  L.push("| \u{1F534} High | " + counts.high + " |");
  L.push("| \u{1F7E0} Medium | " + counts.medium + " |");
  L.push("| \u{1F7E1} Low | " + counts.low + " |");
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
    if (result.scanned.length > 200) L.push("\n_\u2026and " + (result.scanned.length - 200) + " more file(s)._");
  }
  L.push("");
  L.push("## Findings");
  L.push("");
  if (!findings.length) L.push("No PII, secrets, Trojan-Source characters or prompt-injection patterns found. \u{1F389}");
  else {
    L.push("| Severity | Rule | Category | File | Line | Issue |");
    L.push("|---|---|---|---|---:|---|");
    const sorted = findings.slice().sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.file.localeCompare(b.file) || a.line - b.line || a.column - b.column);
    for (const f of sorted.slice(0, 150)) {
      L.push("| " + (ICON[f.severity] || f.severity) + " | " + code(f.ruleId) + " " + md(f.name) + " | " + md(CAT[f.category] || f.category) + " | " + code(safeText(f.file)) + " | " + f.line + " | " + md(safeText(f.message)) + " |");
    }
    if (findings.length > 150) L.push("\n_\u2026and " + (findings.length - 150) + " more finding(s). See the SARIF report._");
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
  L.push("<sub>" + TOOL_DISPLAY + " \xB7 Offline CLI & SDKs: [LLM & RAG Data Engineering Kit 2026](" + GUMROAD_URL + ") \xB7 Try it in the browser: [free playground](" + PLAYGROUND + ") \xB7 More developer tools: [Gumroad store](" + GUMROAD_STORE + ") \xB7 Data APIs: [RapidAPI](" + RAPIDAPI_URL + ")</sub>");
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
  process.stdout.write("\u2705 " + TOOL_DISPLAY + " passed: " + result.filesScanned + " file(s), " + findings.length + " finding(s) below fail-on=" + cfg.failOn + ".\n");
  return 0;
}
module.exports = { run, readConfig, scanTarget, buildSummary, breaches, countBySeverity, parseIgnoreRules, parseBool, VERSION, OUTPUTS };
var isEntry = typeof require !== "undefined" && typeof module !== "undefined" && require.main === module;
if (isEntry) {
  run().then(
    (c) => {
      process.exitCode = c;
    },
    (err) => {
      annotate("error", "Unexpected error: " + (err && err.stack ? err.stack : err));
      process.exitCode = 1;
    }
  );
}
