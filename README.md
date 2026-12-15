# Package Health & CVE Auditor (npm, PyPI, crates.io) — MCP Ready

Audit open-source dependencies across **npm**, **PyPI**, and **crates.io** in seconds. Built specifically for **AI coding agents (MCP)**, CI/CD security gates, and software supply-chain due diligence.

## Why use this Actor?

LLMs rely on outdated training data and frequently recommend deprecated, vulnerable, or even hallucinated (*slopsquatted*) packages. This Actor queries official live registries and Google's **OSV.dev** vulnerability database directly — with **zero browser overhead and zero proxy costs** — returning clean JSON plus a compact `llmSummary` ready for AI agent context windows.

### What it checks per package
- **Live Security Advisories (OSV.dev)**: CVE, GHSA, PYSEC, and RUSTSEC vulnerabilities with severity & fixed versions.
- **Slopsquatting & Hallucination Guard**: Flags non-existent packages, newly created low-download packages, and missing source repositories.
- **Maintenance Health**: Detects `deprecated` / `yanked` packages, stale release ages (>1y / >2y / >3y), and outdated pinned versions.
- **License Compliance**: Classifies licenses into `permissive` (MIT/Apache/BSD/ISC), `weak_copyleft` (LGPL/MPL), `strong_copyleft` (GPL/AGPL), or `unknown`.
- **Bulk Manifest Support**: Paste an entire `package.json`, `requirements.txt`, or `Cargo.toml` to audit all dependencies in one run.

## Pricing (Pay-per-Event)

This Actor uses transparent **Pay-per-Event (PPE)** billing:
- Event name: `package-audited` — billed once per package audited.
- Respects your Apify `maxTotalChargeUsd` spending limit automatically and stops gracefully if the budget cap is reached.

## Input Example

```json
{
  "packages": [
    "npm:lodash@4.17.15",
    "pypi:requests",
    "crates:serde"
  ],
  "checkVulnerabilities": true,
  "concurrency": 4
}
```

Or paste a `package.json` / `requirements.txt` / `Cargo.toml` directly using `manifestType` + `manifestContent`.

## Output Example

```json
{
  "ecosystem": "npm",
  "packageName": "lodash",
  "exists": true,
  "auditedVersion": "4.17.15",
  "latestVersion": "4.17.21",
  "healthScore": 65,
  "grade": "C",
  "riskLevel": "critical",
  "recommendedAction": "upgrade_required",
  "vulnerabilityCount": 3,
  "license": "MIT",
  "licenseCategory": "permissive",
  "monthlyDownloads": 180000000,
  "flags": ["CRITICAL_CVE_DETECTED(1)", "OUTDATED_VERSION(audited=4.17.15,latest=4.17.21)"],
  "llmSummary": "[CRITICAL | 65/100 (C)] npm:lodash@4.17.15 — 3 OSV advisory(ies) (...); license=MIT (permissive); ... Action: upgrade_required."
}
```

## Using with MCP (Claude, Cursor, Antigravity, LangChain)

Connect this Actor through the official **Apify MCP Server** (`https://mcp.apify.com`) so your AI coding assistant automatically audits every new dependency before running `npm install`, `pip install`, or `cargo add`.
