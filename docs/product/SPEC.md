# BotRange spec

Dec 9, 2026 · @Chris

## Overview

BotRange is an open-source test harness that fires real bot, scraper, crawler and vulnerability-scanning traffic at a bot defense the operator owns, then scores what the defense caught, what it missed and which real users it wrongly blocked. It is the defender-side counterpart to the stealth-automation benchmarks scraping vendors already publish.

Where this spec and the [BotRange PRD](https://claude.ai/artifact/EsCoe2raqFGovP5GxEuqGv) differ, the PRD is current. It owns the traffic dimensions, verdict model, scoring semantics and architecture.

- **Repo:** `webdecoy/botrange`, Apache 2.0, maintained by WebDecoy
- **CLI:** `botrange`
- **Taxonomy:** every scenario is tagged with an OWASP Automated Threat (OAT) ID and mapped to related OWASP standards

### Who it is for

- **Site owners and AppSec teams** validating a bot defense before and after changes
- **Detection vendors** benchmarking their engines against a public, reproducible method
- **AI agent builders** confirming that signed agents are recognized and allowed
- **Researchers** who need reproducible runs and trace datasets

### In scope

- Bots, scrapers and crawlers, including AI training crawlers and AI agents
- Vulnerability scanning, footprinting and fingerprinting traffic
- Automated abuse of business flows: account, commerce, content and API abuse
- False-positive measurement against real browsers and good bots

### Out of scope

- **Framework or actor attribution.** BotRange measures whether a behavior is detected, not who is behind it.
- **Volumetric denial of service.** Only rate-capped resource-exhaustion patterns run.
- **Cashing out (OAT-012).** It has no web-side signal to test.
- **Bundled CAPTCHA solvers.** BotRange ships an adapter interface only.

## OWASP alignment

BotRange adopts OWASP vocabulary end to end. Scenarios are named by OAT ID, findings cite the OWASP control they test, and reports can be filtered by any of the standards below. OWASP names and IDs are used as references only; BotRange is not an OWASP project and makes no OWASP certification claims.

| OWASP source | What BotRange uses it for | Key references |
| --- | --- | --- |
| [Automated Threats to Web Applications](https://owasp.org/projects/automated-threats-to-web-applications?tab=ontology) | Primary scenario taxonomy. Every scenario carries one or more OAT IDs | OAT-001 to OAT-021 |
| [API Security Top 10 2023](https://owasp.org/projects/api-security-project) | API abuse scenarios and finding severity for API targets | API6 Unrestricted Access to Sensitive Business Flows, API4 Unrestricted Resource Consumption, API1 Broken Object Level Authorization, API2 Broken Authentication |
| [ASVS](https://owasp.org/projects/asvs) | Pass or fail verdicts mapped to verification requirements, so a run can serve as evidence in an ASVS review | 4.0.3 V11.1.2 realistic human time, V11.1.3 business action limits, V11.1.4 anti-automation, V2.2.1 credential anti-automation |
| Core Rule Set (CRS) | Baseline detector and scanner-signature reference. CRS rule group 913 (Scanner Detection) is a bundled reference target | 913100 security scanner user agent, 913101 scripting HTTP client, 913102 crawler or bot |
| Web Security Testing Guide (WSTG) | Test-case naming for business-logic and authentication scenarios | WSTG-BUSL-05 function use limits, WSTG-BUSL-07 application misuse defenses, WSTG-ATHN-03 lockout |
| [Bot Management and Anti-Automation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet) | Remediation guidance linked from every finding | Per-control recommendations |
| Top 10 for LLM Applications 2025 | Abuse of a site's own AI features | LLM10 Unbounded Consumption |
| ZAP | Bundled DAST adapter for the vulnerability-scanning tier | Spider, active scan |

### Rules for using OWASP references

1. A scenario without an OAT ID is not accepted into the catalog.
2. A finding lists every OWASP reference it bears on, most specific first.
3. ASVS mappings name the version. 4.0.3 IDs are used until the 5.0 business-logic and anti-automation requirements are mapped (see open questions).
4. Reports offer an OWASP view: coverage by OAT ID, pass or fail by ASVS requirement, and API Top 10 exposure.

## Scenario catalog

The catalog covers 19 of the 21 OATs. OAT-012 is excluded and OAT-015 runs only as rate-capped patterns. Each scenario is a versioned YAML file with its OAT IDs, the target flow it needs (login, signup, checkout, search, API), and its pass criteria.

| OAT | Threat | BotRange scenarios | Related OWASP | Phase |
| --- | --- | --- | --- | --- |
| OAT-001 | Carding | Repeated small authorizations against a test checkout with synthetic card numbers | API6, ASVS V11.1.3 | v1 |
| OAT-002 | Token Cracking | Coupon, voucher and gift-card code guessing | API6, WSTG-BUSL-05 | v1 |
| OAT-003 | Ad Fraud | Automated clicks and impressions on test ad slots | ASVS V11.1.4 | Later |
| OAT-004 | Fingerprinting | Tech-stack identification (Wappalyzer and WhatWeb patterns), version probing | CRS 913 | v1 |
| OAT-005 | Scalping | Fast add-to-cart and checkout on limited test inventory | API6 | v1 |
| OAT-006 | Expediting | Skipping steps in multi-step flows, AI agents completing flows faster than humans | ASVS V11.1.1, V11.1.2 | v1 |
| OAT-007 | Credential Cracking | Brute force and password spray against test accounts | API2, ASVS V2.2.1, WSTG-ATHN-03 | v1 |
| OAT-008 | Credential Stuffing | Synthetic credential lists against test accounts, distributed across proxies | API2, ASVS V2.2.1 | v1 |
| OAT-009 | CAPTCHA Defeat | Modifier: challenge solved by a human-in-the-loop adapter, token replayed by the bot | ASVS V11.1.4 | v1 (adapter only) |
| OAT-010 | Card Cracking | Guessing expiry and CVV combinations on a test card | API6 | Later |
| OAT-011 | Scraping | Catalog and price scraping, AI training crawlers (declared and undeclared), direct API scraping, AI agent page extraction | API6, API4 | v1 |
| OAT-012 | Cashing Out | Excluded: no web-side signal to test | n/a | Excluded |
| OAT-013 | Sniping | Last-second bids or bookings on a test auction | API6 | Later |
| OAT-014 | Vulnerability Scanning | nuclei templates, ZAP active scan, ffuf and feroxbuster path discovery, sqlmap and dalfox probes, AI and cyber-model-driven scanning | CRS 913, WSTG | v1 |
| OAT-015 | Denial of Service | Rate-capped resource exhaustion only: expensive search, report generation, GraphQL batching | API4, LLM10 | v1 (capped) |
| OAT-016 | Skewing | Fake votes, reviews and analytics pollution | ASVS V11.1.4 | Later |
| OAT-017 | Spamming | Form, comment and lead spam | ASVS V11.1.4 | v1 |
| OAT-018 | Footprinting | Probing for .env, .git and backups, source map and JS bundle harvesting, swagger.json and GraphQL introspection, out-of-band callbacks | CRS 913, API9 | v1 |
| OAT-019 | Account Creation | Bulk signup, SMS pumping through OTP endpoints | API6, ASVS V11.1.3 | v1 |
| OAT-020 | Account Aggregation | Intermediary apps logging in on behalf of many users | API2 | Later |
| OAT-021 | Denial of Inventory | Holding carts or bookings without completing them | API6 | Later |

### Scenarios outside a single OAT

- **Spoofed good bots:** a Googlebot or Bingbot user agent from a non-matching IP, checked by reverse DNS (OAT-011 or OAT-014 depending on the payload)
- **Object-ID walking:** sequential enumeration of resource IDs (API1, OAT-011)
- **AI feature abuse:** scraping a site's chatbot or draining free-tier inference (LLM10, OAT-011)
- **Detection bypass paths:** calling the API directly and skipping the JS sensor, replaying a solved token from a new fingerprint (applies to every OAT)

### Evasion modifiers

Any scenario can run with any of these applied: residential or mobile proxy rotation, low-and-slow pacing, fingerprint rotation per request, token and cookie replay across clients, and human-in-the-loop challenge solving.

## Traffic dimensions

Each cell is described on independent dimensions rather than one linear tier: runtime sophistication (R0 HTTP automation, R1 non-browser mimicry, R2 stock browser automation, R3 hardened browser automation), controller (script or model-driven), identity (undeclared, declared, validly signed, invalidly signed or unresolved) and conditions (pacing, concurrency, network class, fingerprint rotation). A legitimate browser baseline and a verified-agent baseline run beside the attack scenarios. Reports may summarize the highest contiguous runtime level held from R0 upward. Full definitions are in the [BotRange PRD](https://claude.ai/artifact/EsCoe2raqFGovP5GxEuqGv) and are versioned with `SCORING.md`.

## Web Bot Auth track

BotRange tests both directions: whether a defense catches unsigned automation, and whether it correctly admits bots and agents that identify themselves. The second half is scored separately so agent builders can run it on its own with `botrange agent-check`.

The track follows the IETF Web Bot Auth drafts, where [every bot request is signed with a key the bot's provider owns](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html), and uses Cloudflare's open-source web-bot-auth libraries (Rust and TypeScript) to generate reference signatures.

### Test cases

| Case | Expected result |
| --- | --- |
| Valid signature, key published in the bot's `/.well-known/http-message-signatures-directory` | Recognized as the declared bot and allowed per policy |
| Valid signature, expired `expires` parameter | Treated as unsigned |
| Signature over the wrong components, or `@authority` not covered | Treated as unsigned |
| Replayed signature with a reused nonce | Rejected and flagged |
| Key ID not in the published directory | Treated as unsigned |
| Declared AI crawler user agent with no signature | Classified as an unverified claim, not as the named crawler |
| Good-bot user agent (Googlebot, Bingbot) from a non-matching IP | Flagged as spoofed |
| Real good bots: uptime monitors, link unfurlers, RSS readers | Allowed; counted in the false-positive corpus |

### Outputs

- Verified-agent admit rate and spoofed-agent catch rate, reported separately from the main detection score
- A conformance badge for agent builders whose signatures pass every case

## Scoring methodology

A run produces component metrics per OAT ID with uncertainty and coverage stated, and any composite score is secondary, and the method lives in a versioned `SCORING.md` that anyone, including competing vendors, can propose changes to. Detection and false positives are always reported together; a catch rate without a false-positive rate is never published.

### Metrics

| Metric | Definition |
| --- | --- |
| Detection rate | Share of scenario sessions flagged or blocked, per OAT ID and per traffic dimension |
| Requests to detection | Median requests a session made before the first flag |
| Business impact allowed | Units of the abused flow that succeeded before detection (logins tested, accounts created, items carted) |
| False-positive rate | Share of the human and good-bot corpus flagged or blocked |
| Signal attribution | Which detector signal fired, when the detector exposes it |
| Verified-agent admit rate | From the Web Bot Auth track |

### False-positive corpus

- Mainstream browsers on desktop and mobile, driven by humans on real devices
- Privacy browsers and settings: Brave, Tor Browser, Safari with tracking prevention, strict content blockers
- VPN, corporate proxy and carrier-grade NAT users
- Assistive technology: screen readers, voice control
- Good bots: search crawlers, uptime monitors, link unfurlers, RSS readers

### Reproducibility

- Every run records tool and version, scenario version, proxy class, model ID and settings for model-driven runs, seed, and a full trace
- Model-driven results are reported as a distribution over repeated runs, never a single pass or fail
- Published scores include the `SCORING.md` version they were computed under

## Safety and disclosure

BotRange only runs against targets the operator has proven they control, and it holds back bypass details until affected vendors have had time to fix them. These rules ship in the code, not just the docs.

### Target ownership

- Default target is a bundled local reference site, so a first run needs no domain
- Any external target requires a DNS TXT record or a well-known file, checked by `botrange verify <domain>` and re-checked before every run
- Verification expires after 30 days and must be renewed

### Run limits

- Request rates are capped per scenario; there is no uncapped mode
- Account-abuse scenarios use synthetic credentials and synthetic card numbers only
- Model-driven runs see only allowed or blocked by default. Detailed detector feedback is available only when the operator also owns the detector under test

### Disclosure policy

1. A bypass of a third-party detector found with BotRange is reported privately to that vendor first.
2. Details are published 90 days after the report, or earlier if the vendor ships a fix.
3. Public leaderboard entries show scores, not reproduction recipes, until the window closes.

### Acceptable use

The license is paired with an acceptable-use policy: testing only systems you own or are authorized to test, and no use against third-party services in breach of their terms.

## Architecture, CLI and licensing

BotRange is a runner that reads scenario files, drives adapters against a verified target, collects what the detector decided, and writes a scored report. Detectors plug in through the same adapter model as traffic sources, and WebDecoy is one detector adapter among several.

### Run pipeline

1. **Verify** the target's ownership record.
2. **Plan** the matrix of scenarios, traffic dimensions and conditions from the config file.
3. **Execute** each cell in an isolated container with its own network egress.
4. **Observe** detector verdicts through the detector adapter (response codes, challenge pages, webhook events or log export).
5. **Score** against `SCORING.md` and write JSON plus an HTML report.

### Design principles

BotRange borrows the structure of agentic attack frameworks and fixes what they lack: ground truth, enforced scope and repeatable runs.

- **Pipeline stages:** verify, plan, execute, observe and score run as separate stages, so a report can be rescored without new traffic.
- **Deterministic root, bounded workers:** the planner is plain code, not a model. Each matrix cell runs in its own container with a fixed budget, timeout and kill switch.
- **MCP action layer:** a user-supplied model drives a cell only through a fixed set of BotRange actions and never gets direct network access.
- **Scope in the network, not the prompt:** all worker traffic exits through one BotRange egress proxy that enforces the verified target list and aggregate budgets; transport fingerprints are captured where the target observes them, not at the proxy.
- **Ground truth on every session:** each session is labeled out of band with its cell, traffic dimensions, expected traffic class and run ID from the start.
- **Signed run manifests:** every run emits a signed manifest (run ID, cells, time window, egress IPs) so any detector can label the traffic as a confirmed test and keep it out of real threat statistics.
- **Behavior over brand:** scenarios are cataloged by behavior and OAT ID, never by attack-framework name. Attribution stays in WebDecoy.

### CLI

| Command | Purpose |
| --- | --- |
| `botrange init` | Create a config and start the local reference target |
| `botrange verify <domain>` | Check the ownership record |
| `botrange run --oat <id> --runtime <level>` | Run a slice of the matrix |
| `botrange replay <finding>` | Re-run one finding after a fix |
| `botrange agent-check` | Run the Web Bot Auth track |
| `botrange report --view owasp` | Coverage by OAT ID, ASVS pass or fail, API Top 10 exposure |

### Detector adapters at launch

- Local reference target behind BotD
- OWASP CRS with ModSecurity or Coraza, scanner-detection group enabled
- WebDecoy
- Generic adapter that reads verdicts from HTTP responses and logs, for any other vendor

### CI

A GitHub Action runs a chosen matrix nightly against staging and fails the build when the detection rate drops or the false-positive rate rises beyond set thresholds.

### Licensing and open-core boundary

| Open source (Apache 2.0) | WebDecoy hosted tier |
| --- | --- |
| Runner, CLI, scenario catalog, scoring spec | Managed runs on residential and mobile networks and real devices |
| Detector and traffic adapter SDK | Model-driven runs at scale with detector feedback |
| Local reference target | Private early-warning feed of new bypasses |
| Report format | Scheduled runs, history and team dashboards |

Adapters for tools under copyleft or custom binary licenses are fetched and run as separate processes at runtime, never vendored into the repo.

## Roadmap and open questions

v1 ships the runner, the local reference target, the v1 scenarios in the catalog and the Web Bot Auth track; the hosted tier follows once the open-source project has outside users.

1. **v0.1 private alpha:** runner, CLI, local target, OAT-007, OAT-008, OAT-011, OAT-014, OAT-018, CRS and BotD detector adapters
2. **v0.5 public beta:** remaining v1 scenarios, Web Bot Auth track, OWASP report view, GitHub Action
3. **v1.0:** `SCORING.md` frozen at 1.0, disclosure process live, first public scorecard for WebDecoy
4. **After v1:** later-phase OATs, hosted tier, leaderboard open to vendor submissions

### Open questions

- [ ] Map ASVS 5.0 business-logic and anti-automation requirements to replace the 4.0.3 IDs
- [ ] Approach the OWASP Automated Threats project about listing BotRange as a related tool
- [ ] Choose verification expiry and rate caps per scenario
- [ ] Decide whether the false-positive corpus is recorded traffic, live device runs, or both
- [ ] Confirm domain and package names: botrange.dev, npm and PyPI `botrange`, `ghcr.io/webdecoy/botrange`

## Sources

- [OWASP Automated Threats to Web Applications, OAT ontology](https://owasp.org/projects/automated-threats-to-web-applications?tab=ontology)
- [OWASP API Security Project](https://owasp.org/projects/api-security-project)
- [OWASP ASVS](https://owasp.org/projects/asvs)
- [OWASP Bot Management and Anti-Automation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet)
- [IETF draft: HTTP Message Signatures for Bots](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html)
- [Cloudflare Web Bot Auth documentation](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth)
