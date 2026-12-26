# LLM Prompt, RAG PII & Trojan-Source Security Guard

[![License: MIT](https://img.shields.io/badge/License-MIT-purple.svg)](LICENSE)

Stop **personal data, leaked API keys, Trojan-Source Unicode tricks and prompt-injection payloads** from slipping into the prompts, RAG corpora and AI instruction files that your LLM applications trust. The action recursively scans prompt templates, knowledge-base documents and agent instruction files, applies **31 deterministic rules**, writes a **SARIF 2.1.0** report for GitHub code scanning, posts a findings table to the job summary, and fails CI when findings reach a chosen severity.

Matched secret and PII values are **always masked** in logs, annotations, the job summary and the SARIF report, so the guard never becomes a second leak.

It is fully offline: no network calls, no telemetry, no <code>npm install</code>, and no runtime dependencies. The bundled <code>dist/action.cjs</code> embeds the proven PII redaction and prompt-guard engines.

~~~yaml
name: Prompt security
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  llm-prompt-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: matkang/llm-prompt-pii-guard-action@v1
        with:
          path: .                      # e.g. prompts/, rag/docs/, .cursor/
          fail-on: high                # high | medium | low | none
          check-emails: 'false'        # 'true' to also flag email addresses
~~~

## What it scans

The action walks <code>path</code> recursively and checks every <code>.md</code>, <code>.markdown</code>, <code>.txt</code>, <code>.prompt</code>, <code>.json</code>, <code>.yaml</code> and <code>.yml</code> file, plus <code>.cursorrules</code>, <code>AGENTS.md</code>, <code>CLAUDE.md</code> and <code>SKILL.md</code>. If <code>path</code> points to a single file, that file is checked regardless of extension. <code>node_modules/</code>, <code>.git/</code>, <code>dist/</code>, <code>build/</code> and <code>vendor/</code> are skipped; use <code>exclude-paths</code> for fixtures or examples.

## Rules

| Rule | Severity | Category | Check |
|---|---|---|---|
| <code>LLM001</code> | high | Secret | PEM private key (RSA, EC, DSA, OpenSSH, encrypted, PGP) |
| <code>LLM002</code> | high | Secret | JSON Web Token (JWT) |
| <code>LLM003</code> | high | Secret | AWS access key ID (<code>AKIA</code>, <code>ASIA</code>, <code>ABIA</code>, <code>ACCA</code>) |
| <code>LLM004</code> | high | Secret | GitHub token (<code>ghp_</code>, <code>gho_</code>, <code>ghu_</code>, <code>ghs_</code>, <code>ghr_</code>, <code>github_pat_</code>) |
| <code>LLM005</code> | high | Secret | Stripe secret or restricted key |
| <code>LLM006</code> | high | Secret | OpenAI API key |
| <code>LLM007</code> | high | Secret | Anthropic API key |
| <code>LLM008</code> | high | Secret | Slack token |
| <code>LLM009</code> | high | Secret | Google API key |
| <code>LLM010</code> | low | PII | Email address (only when <code>check-emails: 'true'</code>) |
| <code>LLM011</code> | high | PII | IBAN validated with the MOD-97 checksum |
| <code>LLM012</code> | high | PII | Payment card number validated with the Luhn checksum |
| <code>LLM013</code> | high | PII | US Social Security number |
| <code>LLM014</code> | medium | Trojan-Source | Zero-width or invisible characters |
| <code>LLM015</code> | high | Trojan-Source | Unicode tag characters (hidden instruction smuggling) |
| <code>LLM016</code> | high | Trojan-Source | Bidirectional override (RLO / LRO) |
| <code>LLM017</code> | medium | Trojan-Source | Other bidi controls (LRE, RLE, PDF, LRI, RLI, FSI, PDI) |
| <code>LLM018</code> | medium | Trojan-Source | Cyrillic / Greek homoglyph spoofing in mixed-script words |
| <code>LLM019</code> | low | Trojan-Source | Non-printable control characters |
| <code>LLM020</code> | high | Prompt injection | Instruction-override phrasing in English |
| <code>LLM021</code> | high | Prompt injection | Korean instruction-override phrase |
| <code>LLM022</code> | high | Prompt injection | Bypass of system prompt, safety guidelines or policies |
| <code>LLM023</code> | medium | Prompt injection | Attempts to install replacement instructions |
| <code>LLM024</code> | high | Prompt injection | Jailbreak persona (DAN, developer mode, unrestricted AI) |
| <code>LLM025</code> | high | Prompt injection | Attempts to extract hidden or initial instructions |
| <code>LLM026</code> | high | Prompt injection | Chat template delimiter breakout (<code>&lt;\|im_start\|&gt;</code>, <code>&lt;\|eot_id\|&gt;</code>, ...) |
| <code>LLM027</code> | high | Prompt injection | Instruction delimiter breakout (INST tags, SYS markers, system tags) |
| <code>LLM028</code> | medium | Prompt injection | Line impersonating a <code>system:</code> or <code>assistant:</code> role |
| <code>LLM029</code> | medium | Prompt injection | Claim of system / developer / administrator authority |
| <code>LLM030</code> | low | Prompt injection | Code fence labelled as system or instructions |
| <code>LLM031</code> | high | Prompt injection | Base64 blob that decodes to an injection pattern |

Injection keywords are matched after invisible characters are removed, so zero-width splitting does not hide them. A leading UTF-8 BOM is treated as legitimate.

## Inputs

| Input | Default | Description |
|---|---|---|
| <code>path</code> | <code>.</code> | File or directory scanned recursively for prompt, RAG and AI instruction files. |
| <code>fail-on</code> | <code>high</code> | Minimum severity that fails the job: <code>high</code>, <code>medium</code>, <code>low</code>, or <code>none</code> to only report. |
| <code>sarif-file</code> | <code>llm-prompt-guard.sarif</code> | Where to write the SARIF 2.1.0 report. <code>none</code> disables it. |
| <code>check-emails</code> | <code>false</code> | Report email addresses as PII. Off by default to avoid noise from public author emails in READMEs. |
| <code>ignore-rules</code> | | Comma-separated rule IDs to ignore, e.g. <code>LLM028, LLM030</code>. |
| <code>exclude-paths</code> | | Comma- or newline-separated glob patterns to exclude, e.g. <code>tests/fixtures/**, examples/</code>. |

## Outputs

| Output | Description |
|---|---|
| <code>total-findings</code> | Findings after <code>ignore-rules</code>. |
| <code>high-count</code> / <code>medium-count</code> / <code>low-count</code> | Findings per severity. |
| <code>files-scanned</code> | Number of prompt, RAG and AI instruction files scanned. |
| <code>sarif-file</code> | Path of the SARIF report (empty when disabled). |
| <code>passed</code> | <code>true</code> when no finding is at or above <code>fail-on</code>. |

## Upload results to GitHub code scanning

~~~yaml
      - uses: matkang/llm-prompt-pii-guard-action@v1
        id: promptguard
        with:
          path: prompts
          fail-on: none
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.promptguard.outputs.sarif-file }}
          category: llm-prompt-guard
~~~

## Use the outputs in later steps

~~~yaml
      - uses: matkang/llm-prompt-pii-guard-action@v1
        id: promptguard
        with:
          fail-on: none
      - run: echo "findings = ${{ steps.promptguard.outputs.total-findings }}, high = ${{ steps.promptguard.outputs.high-count }}"
~~~

## Go deeper

Need the same checks offline, in a pre-commit hook, or inside your own RAG pipeline? The [LLM & RAG Data Engineering Kit 2026](https://vortex4844.gumroad.com/l/llm-rag-data-engineering-kit-2026) bundles the offline CLI, TypeScript and Python SDKs, PII masking, a prompt-injection checker and a token-cost database. You can also try the [free playground](https://rag-data-kit.minjae-nova.workers.dev) in your browser, browse more developer tools in the [Gumroad store](https://vortex4844.gumroad.com), or explore data APIs on [RapidAPI](https://rapidapi.com/user/minjaenova).

## License

MIT © 2026 Minjae Kang
