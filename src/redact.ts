// Pre-LLM PII & secret redactor with irreversible and reversible (tokenMap) modes.

export type RedactionType =
  | "PRIVATE_KEY"
  | "JWT"
  | "AWS_KEY"
  | "GITHUB_TOKEN"
  | "STRIPE_KEY"
  | "OPENAI_KEY"
  | "ANTHROPIC_KEY"
  | "SLACK_TOKEN"
  | "GOOGLE_API_KEY"
  | "EMAIL"
  | "IBAN"
  | "CARD"
  | "SSN"
  | "IP"
  | "PHONE";

export interface RedactionFinding {
  type: RedactionType;
  /** Placeholder written into the output. */
  placeholder: string;
  /** Unicode code-point offsets in the input. */
  start: number;
  end: number;
  /** Masked preview (never the full original value). */
  preview: string;
}

export interface RedactOptions {
  /** Replace with numbered placeholders and return a tokenMap for restore() (default false). */
  reversible?: boolean;
  /** Restrict detection to these types. */
  types?: RedactionType[];
  /** Placeholder style for irreversible mode: "[REDACTED_EMAIL]" (default) . */
  placeholderPrefix?: string;
}

export interface RedactResult {
  text: string;
  reversible: boolean;
  count: number;
  countsByType: Partial<Record<RedactionType, number>>;
  findings: RedactionFinding[];
  tokenMap: Record<string, string>;
}

interface Candidate {
  type: RedactionType;
  start: number; // UTF-16 index
  end: number;
  value: string;
  priority: number;
}

export function luhnValid(digits: string): boolean {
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

export function ibanValid(iban: string): boolean {
  const s = iban.replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s)) return false;
  const rearranged = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    if (code >= 65 && code <= 90) {
      const v = code - 55; // A=10
      rem = (rem * 100 + v) % 97;
    } else {
      rem = (rem * 10 + (code - 48)) % 97;
    }
  }
  return rem === 1;
}

function ipv4Valid(s: string): boolean {
  const parts = s.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
}

function maskPreview(value: string): string {
  const cps = Array.from(value);
  if (cps.length <= 4) return "*".repeat(cps.length);
  return cps.slice(0, 2).join("") + "*".repeat(Math.min(8, cps.length - 4)) + cps.slice(-2).join("");
}

interface Pattern {
  type: RedactionType;
  re: RegExp;
  priority: number;
  validate?: (m: RegExpExecArray) => boolean;
  group?: number;
}

const PATTERNS: Pattern[] = [
  {
    type: "PRIVATE_KEY",
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g,
    priority: 0,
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
    priority: 3,
  },
  {
    type: "IBAN",
    re: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
    priority: 4,
    validate: (m) => ibanValid(m[0]),
  },
  {
    type: "CARD",
    re: /(?<![\d-])(?:\d[ -]?){12,18}\d(?![ -]?\d)/g,
    priority: 5,
    validate: (m) => {
      const digits = m[0].replace(/[ -]/g, "");
      if (digits.length < 13 || digits.length > 19) return false;
      // consistent separator style
      const seps = m[0].replace(/\d/g, "");
      if (seps.includes(" ") && seps.includes("-")) return false;
      return luhnValid(digits);
    },
  },
  {
    type: "SSN",
    re: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    priority: 6,
  },
  {
    type: "IP",
    re: /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)/g,
    priority: 7,
    validate: (m) => ipv4Valid(m[0]),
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
    },
  },
];

function utf16ToCpIndex(text: string): (i: number) => number {
  // Build map lazily only if astral chars exist.
  let hasAstral = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) { hasAstral = true; break; }
  }
  if (!hasAstral) return (i) => i;
  const map = new Int32Array(text.length + 1);
  let cp = 0;
  let i = 0;
  while (i < text.length) {
    const c = text.charCodeAt(i);
    map[i] = cp;
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      map[i + 1] = cp;
      i += 2;
    } else i += 1;
    cp++;
  }
  map[text.length] = cp;
  return (idx) => map[idx];
}

export function redact(input: string, options: RedactOptions = {}): RedactResult {
  const reversible = options.reversible ?? false;
  const allowed = options.types ? new Set(options.types) : null;
  const candidates: Candidate[] = [];
  for (const p of PATTERNS) {
    if (allowed && !allowed.has(p.type)) continue;
    const re = new RegExp(p.re.source, p.re.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(input))) {
      if (m[0].length === 0) { re.lastIndex++; continue; }
      if (p.validate && !p.validate(m)) continue;
      let value = m[0];
      let start = m.index;
      let end = m.index + value.length;
      if (p.type === "EMAIL") {
        // trim trailing dots
        while (value.endsWith(".")) { value = value.slice(0, -1); end--; }
      }
      if (p.type === "OPENAI_KEY" && value.startsWith("sk-ant-")) continue;
      candidates.push({ type: p.type, start, end, value, priority: p.priority });
    }
  }
  candidates.sort((a, b) => a.priority - b.priority || a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const chosen: Candidate[] = [];
  for (const c of candidates) {
    if (chosen.some((o) => c.start < o.end && o.start < c.end)) continue;
    chosen.push(c);
  }
  chosen.sort((a, b) => a.start - b.start);

  const counters: Partial<Record<RedactionType, number>> = {};
  const valueToPlaceholder = new Map<string, string>();
  const tokenMap: Record<string, string> = {};
  const findings: RedactionFinding[] = [];
  const toCp = utf16ToCpIndex(input);
  let out = "";
  let cursor = 0;
  for (const c of chosen) {
    out += input.slice(cursor, c.start);
    let placeholder: string;
    if (reversible) {
      const key = c.type + "\u0000" + c.value;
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
  out += input.slice(cursor);
  const countsByType: Partial<Record<RedactionType, number>> = {};
  for (const f of findings) countsByType[f.type] = (countsByType[f.type] ?? 0) + 1;
  return { text: out, reversible, count: findings.length, countsByType, findings, tokenMap };
}

export interface RestoreResult {
  text: string;
  restored: number;
  unresolved: string[];
}

/** Restore placeholders produced by reversible redaction. Unknown placeholders are left intact and reported. */
export function restore(redactedText: string, tokenMap: Record<string, string>): RestoreResult {
  let restored = 0;
  const seen = new Set<string>();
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
