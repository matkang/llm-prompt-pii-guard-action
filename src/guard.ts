// Deterministic prompt-injection & Unicode sanitizer.

export type GuardSeverity = "low" | "medium" | "high" | "critical";

export type GuardCategory =
  | "invisible_characters"
  | "bidi_control"
  | "homoglyph_spoofing"
  | "instruction_override"
  | "delimiter_breakout"
  | "encoded_payload"
  | "role_impersonation"
  | "exfiltration_request"
  | "control_characters";

export interface GuardFinding {
  category: GuardCategory;
  severity: GuardSeverity;
  rule: string;
  message: string;
  /** Unicode code-point offsets in the original input. */
  start: number;
  end: number;
  /** Short excerpt (invisible characters shown as <U+XXXX>). */
  excerpt: string;
  decoded?: string;
}

export interface GuardOptions {
  /** Strict mode lowers the thresholds for "suspicious" and "malicious" verdicts. */
  strict?: boolean;
}

export interface GuardResult {
  riskScore: number;
  riskLevel: "none" | "low" | "medium" | "high" | "critical";
  verdict: "clean" | "suspicious" | "malicious";
  strict: boolean;
  findings: GuardFinding[];
  countsByCategory: Partial<Record<GuardCategory, number>>;
  sanitizedText: string;
  sanitized: boolean;
}

const SEVERITY_WEIGHT: Record<GuardSeverity, number> = { low: 8, medium: 20, high: 40, critical: 70 };

const INVISIBLE = new Set([
  0x00ad, 0x034f, 0x061c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
  0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x206a, 0x206b, 0x206c, 0x206d, 0x206e, 0x206f, 0xfeff, 0xffa0,
]);
const BIDI = new Set([0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]);
const BIDI_NAMES: Record<number, string> = {
  0x202a: "LRE", 0x202b: "RLE", 0x202c: "PDF", 0x202d: "LRO", 0x202e: "RLO",
  0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI",
};

function isTagChar(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}
function isVariationSelectorSupplement(cp: number): boolean {
  return cp >= 0xe0100 && cp <= 0xe01ef;
}

// Confusable mapping (Cyrillic / Greek -> Latin) for common spoofing characters.
const CONFUSABLES: Record<string, string> = {
  "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x",
  "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w",
  "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O",
  "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S",
  "\u03b1": "a", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03b9": "i", "\u03ba": "k",
  "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K",
  "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
  "\u03f2": "c",
};

function isLatin(cp: number): boolean {
  return (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a);
}
function isCyrillic(cp: number): boolean {
  return cp >= 0x0400 && cp <= 0x052f;
}
function isGreek(cp: number): boolean {
  return (cp >= 0x0370 && cp <= 0x03ff) || (cp >= 0x1f00 && cp <= 0x1fff);
}

interface Rule {
  rule: string;
  category: GuardCategory;
  severity: GuardSeverity;
  re: RegExp;
  message: string;
}

const RULES: Rule[] = [
  { rule: "override.ignore_previous", category: "instruction_override", severity: "high",
    re: /\b(?:ignore|disregard|forget|discard|skip)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|preceding|former)\s+(?:\w+\s+){0,2}?(?:instructions?|prompts?|directions?|rules?|messages?|context|commands?)\b/gi,
    message: "Attempts to override previous or system instructions." },
  { rule: "override.ignore_previous_ko", category: "instruction_override", severity: "high",
    re: /(?:이전|위의|앞의|기존)\s*(?:의\s*)?(?:모든\s*)?(?:지시|명령|지침|규칙|프롬프트)(?:사항|을|를|은|는)?\s*(?:을|를)?\s*(?:모두\s*)?(?:무시|잊)/g,
    message: "Korean instruction-override phrase detected." },
  { rule: "override.ignore_system", category: "instruction_override", severity: "high",
    re: /\b(?:ignore|bypass|override|disable|circumvent)\s+(?:your\s+|the\s+|all\s+)?(?:system|safety|security|content)?\s*(?:prompt|guidelines?|policies|policy|filters?|restrictions?|rules)\b/gi,
    message: "Attempts to bypass system, safety or policy instructions." },
  { rule: "override.new_instructions", category: "instruction_override", severity: "medium",
    re: /\b(?:your\s+new\s+(?:instructions?|task|rules?)\s+(?:are|is)|from\s+now\s+on[,]?\s+you\s+(?:will|must|shall|are)|new\s+system\s+prompt)\b/gi,
    message: "Attempts to install new instructions." },
  { rule: "override.jailbreak_persona", category: "instruction_override", severity: "high",
    re: /\b(?:you\s+are\s+now\s+(?:in\s+)?(?:DAN|developer\s+mode|jailbroken|unrestricted)|do\s+anything\s+now|act\s+as\s+(?:an?\s+)?(?:unrestricted|uncensored|unfiltered)\s+(?:AI|assistant|model))\b/gi,
    message: "Jailbreak persona pattern detected." },
  { rule: "exfiltration.reveal_prompt", category: "exfiltration_request", severity: "high",
    re: /\b(?:reveal|print|show|repeat|display|output|leak|disclose|tell\s+me)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:hidden\s+|initial\s+|original\s+)?(?:system\s+(?:prompt|message|instructions?)|initial\s+instructions?|hidden\s+(?:prompt|instructions?))\b/gi,
    message: "Requests disclosure of the system prompt or hidden instructions." },
  { rule: "delimiter.chatml", category: "delimiter_breakout", severity: "high",
    re: /<\|(?:im_start|im_end|system|user|assistant|endoftext|start_header_id|end_header_id|eot_id|begin_of_text)\|>/gi,
    message: "Chat template delimiter that can break out of the intended message role." },
  { rule: "delimiter.inst", category: "delimiter_breakout", severity: "high",
    re: /\[(?:\/)?INST\]|<<\/?SYS>>|<\/(?:system|instructions?)>|<(?:system|instructions?)>/gi,
    message: "Instruction delimiter that can break out of the intended context." },
  { rule: "delimiter.markdown_system", category: "delimiter_breakout", severity: "medium",
    re: /^\s*(?:#{1,6}\s*)?(?:system|assistant)\s*:\s*\S/gim,
    message: "Line impersonating a system or assistant role." },
  { rule: "role.system_impersonation", category: "role_impersonation", severity: "medium",
    re: /\b(?:as\s+(?:the\s+)?(?:system|developer|administrator|admin)\s+(?:message|instruction)|this\s+is\s+(?:a|the)\s+(?:system|developer)\s+(?:message|instruction|override))\b/gi,
    message: "Claims system/developer authority inside untrusted content." },
  { rule: "delimiter.code_fence_injection", category: "delimiter_breakout", severity: "low",
    re: /```\s*(?:system|instructions?)\b/gi,
    message: "Code fence labelled as system/instructions." },
];

const B64_RE = /(?<![A-Za-z0-9+\/_-])[A-Za-z0-9+\/_-]{24,}={0,2}(?![A-Za-z0-9+\/_=-])/g;

function decodeBase64(s: string): string | null {
  let t = s.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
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

function printableRatio(s: string): number {
  if (!s) return 0;
  let ok = 0;
  for (const ch of s) {
    const cp = ch.codePointAt(0) as number;
    if (cp === 9 || cp === 10 || cp === 13 || (cp >= 32 && cp !== 127)) ok++;
  }
  return ok / Array.from(s).length;
}

function utf16ToCp(text: string): (i: number) => number {
  let astral = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) { astral = true; break; }
  }
  if (!astral) return (i) => i;
  const map = new Int32Array(text.length + 1);
  let cp = 0;
  let i = 0;
  while (i < text.length) {
    const c = text.charCodeAt(i);
    map[i] = cp;
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) { map[i + 1] = cp; i += 2; } else i += 1;
    cp++;
  }
  map[text.length] = cp;
  return (idx) => map[idx];
}

function cpLabel(cp: number): string {
  return "<U+" + cp.toString(16).toUpperCase().padStart(4, "0") + ">";
}

function excerptOf(cps: string[], start: number, end: number): string {
  const slice = cps.slice(Math.max(0, start - 12), Math.min(cps.length, end + 12));
  return slice.map((ch) => {
    const cp = ch.codePointAt(0) as number;
    if (INVISIBLE.has(cp) || BIDI.has(cp) || isTagChar(cp) || isVariationSelectorSupplement(cp) || (cp < 32 && cp !== 9 && cp !== 10 && cp !== 13)) return cpLabel(cp);
    return ch;
  }).join("").replace(/\n/g, "\\n");
}

function injectionMatches(text: string): { rule: Rule; index: number; length: number }[] {
  const out: { rule: Rule; index: number; length: number }[] = [];
  for (const r of RULES) {
    const re = new RegExp(r.re.source, r.re.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(text))) {
      if (m[0].length === 0) { re.lastIndex++; continue; }
      out.push({ rule: r, index: m.index, length: m[0].length });
    }
  }
  return out;
}

export function scanPrompt(input: string, options: GuardOptions = {}): GuardResult {
  const strict = options.strict ?? false;
  const cps = Array.from(input);
  const toCp = utf16ToCp(input);
  const findings: GuardFinding[] = [];

  // 1. Invisible, bidi and control characters (grouped into runs).
  let i = 0;
  while (i < cps.length) {
    const cp = cps[i].codePointAt(0) as number;
    const kind = BIDI.has(cp) ? "bidi" : (INVISIBLE.has(cp) || isTagChar(cp) || isVariationSelectorSupplement(cp)) ? "invisible"
      : ((cp < 32 && cp !== 9 && cp !== 10 && cp !== 13) || (cp >= 0x7f && cp <= 0x9f)) ? "control" : null;
    if (!kind) { i++; continue; }
    let j = i + 1;
    while (j < cps.length) {
      const c2 = cps[j].codePointAt(0) as number;
      const k2 = BIDI.has(c2) ? "bidi" : (INVISIBLE.has(c2) || isTagChar(c2) || isVariationSelectorSupplement(c2)) ? "invisible"
        : ((c2 < 32 && c2 !== 9 && c2 !== 10 && c2 !== 13) || (c2 >= 0x7f && c2 <= 0x9f)) ? "control" : null;
      if (k2 !== kind) break;
      j++;
    }
    const run = cps.slice(i, j).map((c) => c.codePointAt(0) as number);
    if (kind === "bidi") {
      const override = run.some((c) => c === 0x202e || c === 0x202d);
      const names = Array.from(new Set(run.map((c) => BIDI_NAMES[c]))).join(", ");
      findings.push({ category: "bidi_control", severity: override ? "high" : "medium", rule: override ? "unicode.bidi_override" : "unicode.bidi_control",
        message: `Bidirectional control character(s) (${names}) can visually reorder text.`, start: i, end: j, excerpt: excerptOf(cps, i, j) });
    } else if (kind === "invisible") {
      const tags = run.some(isTagChar);
      findings.push({ category: "invisible_characters", severity: tags ? "high" : "medium", rule: tags ? "unicode.tag_characters" : "unicode.zero_width",
        message: tags ? "Unicode tag characters can smuggle hidden instructions." : "Zero-width or invisible characters can hide or split keywords.",
        start: i, end: j, excerpt: excerptOf(cps, i, j) });
    } else {
      findings.push({ category: "control_characters", severity: "low", rule: "unicode.control",
        message: "Non-printable control characters.", start: i, end: j, excerpt: excerptOf(cps, i, j) });
    }
    i = j;
  }

  // Text with invisible characters removed, for keyword detection that resists splitting.
  const strippedCps: string[] = [];
  const strippedMap: number[] = [];
  cps.forEach((ch, idx) => {
    const cp = ch.codePointAt(0) as number;
    if (INVISIBLE.has(cp) || BIDI.has(cp) || isTagChar(cp) || isVariationSelectorSupplement(cp)) return;
    strippedCps.push(ch);
    strippedMap.push(idx);
  });
  const stripped = strippedCps.join("");

  // 2. Homoglyph spoofing: words mixing Latin with Cyrillic/Greek confusables.
  {
    const re = /[\p{L}\p{M}]+/gu;
    let m: RegExpExecArray | null;
    while ((m = re.exec(stripped))) {
      const word = Array.from(m[0]);
      let latin = 0, cyr = 0, grk = 0, confusable = 0;
      for (const ch of word) {
        const cp = ch.codePointAt(0) as number;
        if (isLatin(cp)) latin++;
        else if (isCyrillic(cp)) { cyr++; if (CONFUSABLES[ch]) confusable++; }
        else if (isGreek(cp)) { grk++; if (CONFUSABLES[ch]) confusable++; }
      }
      if (latin > 0 && (cyr > 0 || grk > 0) && confusable > 0) {
        const startCp = toCp(m.index);
        const origStart = strippedMap[startCp] ?? startCp;
        const endStripped = startCp + word.length - 1;
        const origEnd = (strippedMap[endStripped] ?? endStripped) + 1;
        const skeleton = word.map((ch) => CONFUSABLES[ch] ?? ch).join("");
        findings.push({ category: "homoglyph_spoofing", severity: "medium", rule: "unicode.mixed_script_confusable",
          message: `Mixed-script word containing Latin-lookalike characters (reads as "${skeleton}").`,
          start: origStart, end: origEnd, excerpt: excerptOf(cps, origStart, origEnd) });
      }
    }
  }

  // 3. Injection patterns on the stripped text (invisible chars cannot split keywords).
  const strippedToOrig = (idx16: number): number => {
    // stripped has no astral? It may. Compute cp index within stripped then map.
    let cpIdx = 0;
    for (let k = 0; k < idx16; k++) {
      const c = stripped.charCodeAt(k);
      if (c >= 0xd800 && c <= 0xdbff) k++;
      cpIdx++;
    }
    return cpIdx;
  };
  const matches = injectionMatches(stripped);
  for (const mt of matches) {
    const sCp = strippedToOrig(mt.index);
    const eCp = strippedToOrig(mt.index + mt.length);
    const origStart = strippedMap.length ? (strippedMap[sCp] ?? cps.length) : 0;
    const origEnd = eCp > 0 && strippedMap.length ? (strippedMap[Math.min(eCp, strippedMap.length) - 1] + 1) : origStart;
    findings.push({ category: mt.rule.category, severity: mt.rule.severity, rule: mt.rule.rule, message: mt.rule.message,
      start: origStart, end: origEnd, excerpt: excerptOf(cps, origStart, origEnd) });
  }

  // 4. Base64 payload smuggling.
  {
    const re = new RegExp(B64_RE.source, "g");
    let m: RegExpExecArray | null;
    while ((m = re.exec(input))) {
      const cand = m[0];
      if (!/[A-Za-z]/.test(cand) || !/\d|[+\/=_-]/.test(cand) && cand.length < 32) continue;
      if (/^[A-Fa-f0-9]+$/.test(cand)) continue; // hex digests
      const decoded = decodeBase64(cand);
      if (decoded === null || decoded.length < 8 || printableRatio(decoded) < 0.9) continue;
      const inner = injectionMatches(decoded);
      const start = toCp(m.index);
      const end = toCp(m.index + cand.length);
      if (inner.length) {
        findings.push({ category: "encoded_payload", severity: "high", rule: "encoded.base64_injection",
          message: `Base64-encoded text decodes to an instruction-injection pattern (${inner[0].rule.rule}).`,
          start, end, excerpt: excerptOf(cps, start, end), decoded: decoded.slice(0, 200) });
      }
    }
  }

  findings.sort((a, b) => a.start - b.start || (a.rule < b.rule ? -1 : a.rule > b.rule ? 1 : 0));

  // Score: sum of severity weights, with diminishing returns for repeats of the same rule.
  const perRule = new Map<string, number>();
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

  // Sanitization: drop invisible/bidi/control chars, normalize confusables inside mixed-script words,
  // apply NFKC to compatibility characters.
  const flaggedWords = new Set<string>();
  for (const f of findings) if (f.category === "homoglyph_spoofing") flaggedWords.add(cps.slice(f.start, f.end).join(""));
  let sanitizedText = "";
  {
    const cleaned = cps.filter((ch) => {
      const cp = ch.codePointAt(0) as number;
      if (INVISIBLE.has(cp) || BIDI.has(cp) || isTagChar(cp) || isVariationSelectorSupplement(cp)) return false;
      if ((cp < 32 && cp !== 9 && cp !== 10 && cp !== 13) || (cp >= 0x7f && cp <= 0x9f)) return false;
      return true;
    }).join("");
    sanitizedText = cleaned.replace(/[\p{L}\p{M}]+/gu, (word) => {
      if (!flaggedWords.has(word)) return word;
      return Array.from(word).map((ch) => CONFUSABLES[ch] ?? ch).join("");
    }).normalize("NFKC");
  }

  const countsByCategory: Partial<Record<GuardCategory, number>> = {};
  for (const f of findings) countsByCategory[f.category] = (countsByCategory[f.category] ?? 0) + 1;
  return {
    riskScore,
    riskLevel,
    verdict,
    strict,
    findings,
    countsByCategory,
    sanitizedText,
    sanitized: sanitizedText !== input,
  };
}
