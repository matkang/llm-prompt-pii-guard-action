"use strict";
/**
 * Rule catalogue and per-file analysis for LLM Prompt, RAG PII & Trojan-Source Security Guard.
 * Built on the proven redact.ts (PII & secret detection with Luhn / MOD-97 validation)
 * and guard.ts (Trojan-Source Unicode & prompt-injection detection) engines, copied verbatim.
 */
const { redact } = require("./redact.ts");
const { scanPrompt } = require("./guard.ts");

const VERSION = "1.0.0";

const RULES = [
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
  { ruleId: "LLM031", key: "encoded.base64_injection", name: "Base64-smuggled injection", category: "prompt_injection", severity: "high", description: "Base64-encoded blob that decodes to an instruction-injection pattern.", fix: "Remove the encoded payload and investigate how it entered the repository." },
];

const RULE_BY_KEY = new Map(RULES.map((r) => [r.key, r]));
const RULE_BY_ID = new Map(RULES.map((r) => [r.ruleId, r]));

const PII_TYPES_BASE = ["PRIVATE_KEY", "JWT", "AWS_KEY", "GITHUB_TOKEN", "STRIPE_KEY", "OPENAI_KEY", "ANTHROPIC_KEY", "SLACK_TOKEN", "GOOGLE_API_KEY", "IBAN", "CARD", "SSN"];
// Types that are always masked in any echoed text, even when they are not reported as findings.
const MASK_TYPES_ALWAYS = PII_TYPES_BASE.concat(["EMAIL"]);

const SECRET_LABEL = {
  PRIVATE_KEY: "private key", JWT: "JWT", AWS_KEY: "AWS access key ID", GITHUB_TOKEN: "GitHub token", STRIPE_KEY: "Stripe key",
  OPENAI_KEY: "OpenAI API key", ANTHROPIC_KEY: "Anthropic API key", SLACK_TOKEN: "Slack token", GOOGLE_API_KEY: "Google API key",
  EMAIL: "email address", IBAN: "IBAN", CARD: "payment card number", SSN: "US SSN",
};

/** Map code-point offsets to 1-based line/column (column in Unicode code points). */
function lineIndex(cps) {
  const starts = [0];
  for (let i = 0; i < cps.length; i++) if (cps[i] === "\n") starts.push(i + 1);
  return (cp) => {
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= cp) lo = mid; else hi = mid - 1;
    }
    return { line: lo + 1, column: cp - starts[lo] + 1 };
  };
}

/**
 * Mask every PII/secret value in a piece of text (used for any text echoed into SARIF, logs or summaries).
 * Emails are always masked here, regardless of check-emails.
 */
function maskSecrets(text) {
  if (!text) return text;
  return redact(String(text), { types: MASK_TYPES_ALWAYS }).text;
}

/** Replace invisible/bidi/control characters with <U+XXXX> labels so reports stay readable and inert. */
function labelInvisible(text) {
  return Array.from(String(text)).map((ch) => {
    const cp = ch.codePointAt(0);
    const invisible = (cp < 32 && cp !== 9 && cp !== 10 && cp !== 13) || (cp >= 0x7f && cp <= 0x9f) ||
      [0x00ad, 0x034f, 0x061c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x206a, 0x206b, 0x206c, 0x206d, 0x206e, 0x206f, 0xfeff, 0xffa0].includes(cp) ||
      (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || (cp >= 0xe0000 && cp <= 0xe01ef);
    return invisible ? "<U+" + cp.toString(16).toUpperCase().padStart(4, "0") + ">" : ch;
  }).join("");
}

function safeText(text) {
  return labelInvisible(maskSecrets(text));
}

/**
 * Analyse one file's text.
 * Returns findings: [{ ruleId, name, category, severity, line, column, endLine, endColumn, message, detail }]
 * Every message/detail is redacted: raw secret or PII values are never included.
 */
function analyzeText(text, options = {}) {
  const checkEmails = !!options.checkEmails;
  const cps = Array.from(text);
  const locate = lineIndex(cps);
  const findings = [];

  // 1. PII & secrets.
  const types = checkEmails ? PII_TYPES_BASE.concat(["EMAIL"]) : PII_TYPES_BASE.slice();
  const red = redact(text, { types });
  // Digit runs that belong to an IBAN-shaped token (even one failing MOD-97) are account numbers, not cards.
  const ibanShapes = [];
  {
    const re = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g;
    let m;
    while ((m = re.exec(text))) ibanShapes.push([m.index, m.index + m[0].length]);
  }
  const cpToU16 = (() => {
    const arr = [];
    let u = 0;
    for (const ch of cps) { arr.push(u); u += ch.length; }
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
    const s = locate(f.start);
    const e = locate(Math.max(f.start, f.end - 1));
    const label = SECRET_LABEL[f.type] || f.type;
    findings.push({
      ruleId: rule.ruleId, name: rule.name, category: rule.category, severity: rule.severity,
      line: s.line, column: s.column, endLine: e.line, endColumn: e.column + 1,
      message: (rule.category === "pii" ? "PII detected: " : "Secret detected: ") + label + " (masked: " + f.preview + ", " + (f.end - f.start) + " chars). " + rule.fix,
      detail: f.placeholder,
    });
  }

  // 2. Trojan-Source Unicode & prompt injection.
  const guard = scanPrompt(text);
  for (const g of guard.findings) {
    const rule = RULE_BY_KEY.get(g.rule);
    if (!rule) continue;
    // A leading UTF-8 BOM is legitimate; do not report it.
    if (g.start === 0 && cps[0] === "\uFEFF" && g.rule === "unicode.zero_width" && g.end === 1) continue;
    let severity = g.severity === "critical" ? "high" : g.severity;
    if (!["high", "medium", "low"].includes(severity)) severity = rule.severity;
    const s = locate(g.start);
    const e = locate(Math.max(g.start, g.end - 1));
    let message = g.message;
    let detail = "";
    if (g.category === "encoded_payload" && g.decoded) {
      detail = safeText(g.decoded).replace(/\s+/g, " ").slice(0, 160);
      message += " Decoded (redacted): \"" + detail + "\"";
    } else if (g.category !== "homoglyph_spoofing") {
      detail = safeText(g.excerpt).replace(/\s+/g, " ").slice(0, 160);
    } else {
      detail = safeText(g.excerpt).replace(/\s+/g, " ").slice(0, 160);
    }
    findings.push({
      ruleId: rule.ruleId, name: rule.name, category: rule.category, severity,
      line: s.line, column: s.column, endLine: e.line, endColumn: e.column + 1,
      message: safeText(message) + " " + rule.fix,
      detail,
    });
  }

  findings.sort((a, b) => a.line - b.line || a.column - b.column || a.ruleId.localeCompare(b.ruleId));
  return findings;
}

module.exports = { RULES, RULE_BY_ID, RULE_BY_KEY, VERSION, analyzeText, maskSecrets, labelInvisible, safeText, lineIndex };
