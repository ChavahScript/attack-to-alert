# Data and tools

Every standard, dataset, tool and licence: version seen, size, what it is used for, what may be redistributed, and where the fact comes from. Versions were read on Nov 30, 2026 unless a line says otherwise. They move: `make verify-sources` checks the pins, and section 8 is the list of rows to fill again. Versions, image digests and the hashes of section 1 were read again on Dec 1, 2026 and were the same. Figures of an "earlier trial" (SPEC, conventions) were not recounted unless a line says so.

## 1. Pins

`SOURCES.toml` holds one entry per thing: `name`, `kind`, `version`, `commit`, `sha256`, `url`, `licence`, `licence_url`, `may_redistribute`, `attribution`, `retrieved`. `make verify-sources` recomputes hashes and fails on: a wrong hash, an unlisted file under `gov/catalogs/` or `third_party/`, a file with `may_redistribute = false` that git tracks, a revoked or deprecated MITRE ATT&CK® identifier anywhere in `rules/`, `scenarios/` or `gov/`, a withdrawn NIST identifier.

Files checked by hash on Nov 30 and, downloaded anew, on Dec 1, 2026 (RSigma: size and SHA-256 as GitHub's release page gives them, not downloaded again):

| File | Bytes | SHA-256 | Where |
|---|---|---|---|
| ATT&CK Enterprise 20.1 (STIX) | 55,277,605 | `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5` | [attack-stix-data](https://github.com/mitre-attack/attack-stix-data), `enterprise-attack/enterprise-attack-20.1.json` (706 active techniques and sub-techniques) |
| ATLAS 2026.11 | 1,277,908 | `e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce` | [atlas-data](https://github.com/mitre-atlas/atlas-data), `dist/v6/ATLAS-2026.11.yaml`, commit `1d789c03` |
| NIST CSF 2.0 (OSCAL) | 341,930 | `0ac12904a4bcd877ec91be8e7ddc27278c88b0088c7db77d60ee24918e2563e2` | [oscal-content](https://github.com/usnistgov/oscal-content) at `f0de6d8d8c059d374f15e0ae07508d82e370fc1d`, `nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json` |
| NIST SP 800-53 Rev. 5 Release 5.2.0 (OSCAL, minified) | 4,909,051 | `1cbaf5f25aa1c70610324e278323f1d3be380b9183a0e1f44074976d5da55291` | same commit, `nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog-min.json` (1,196 entries, 182 withdrawn) |
| OWASP ASVS 5.0.0 (CSV) | 105,100 | `98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680` | [ASVS](https://github.com/OWASP/ASVS), tag `v5.0.0`, `5.0/docs_en/` (345 requirements) |
| RSigma 0.28.0, macOS arm64 | 23,201,792 | `4665a75132b929f9e1a6c2ae717b0e5f7397a2dca5a856d9426e3ecbe05f5591` | [release](https://github.com/timescale/rsigma/releases/tag/v0.28.0), hash from its `SHA256SUMS` |
| RSigma 0.28.0, Linux x86-64 | 25,931,432 | `bc6325a97e891832f6753930c19b60c79f434632314073e61a80640b870571ce` | same |

Image digests seen on Docker Hub: `postgres:18-alpine` `sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71` (about 118 MB compressed, arm64); `python:3.13-slim` `sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7` (about 43 MB). Pin the digest of the day the lab is first built, not these.

## 2. Standards

| Standard | Version | Used for | Licence or terms |
|---|---|---|---|
| MITRE ATT&CK | 20.1 (version 20 of Oct 13, 2026; the 20.1 file was committed on Nov 5, 2026; Enterprise: 15 tactics, 227 techniques, 479 sub-techniques) | technique identifiers in rules and scenarios | royalty-free, with the notice of section 6 ([terms](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)); the name is a trademark and may not be part of a product name ([FAQ](https://attack.mitre.org/resources/faq/)) |
| MITRE ATLAS | 2026.11 (Nov 27, 2026) | identifiers for module B | data under Apache-2.0 ([licence](https://github.com/mitre-atlas/atlas-data/blob/main/LICENSE)); `CHECK:` separate website terms could not be read |
| OWASP API Security Top 10 | 2023 | scenarios | CC BY-SA 4.0 on the project's site; `CHECK:` per page ([list](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)) |
| OWASP Top 10 | 2025 | A05, A09 and A03 references | [site](https://top10.owasp.org/2025/) |
| OWASP LLM Top 10 | 2026 (LLM01 Prompt Injection, LLM03 Excessive Agency, LLM10 Improper Output Handling). The old address still shows 2025 | module B | CC BY-SA 4.0 ([list](https://genai.owasp.org/top-10-for-llm-applications-2026/)) |
| OWASP Top 10 for Agentic Applications | 2026 (ASI01 to ASI10) | module B | same site ([list](https://genai.owasp.org/top-10-for-agentic-applications-2026/)) |
| OWASP ASVS | 5.0.0 (May 30, 2025) | requirement ids for controls | CC BY-SA 4.0; ids only here |
| CWE | 4.21 (Oct 28, 2026) | weakness ids. CWE-613 is deprecated; CWE-1464 is used | [terms](https://cwe.mitre.org/about/termsofuse.html); read from the official API |
| NIST CSF | 2.0 (Feb 26, 2024) | control matrix | not subject to US copyright ([NIST](https://www.nist.gov/open/copyright-fair-use-and-licensing-statements-srd-data-software-and-technical-series-publications)) |
| NIST SP 800-53 | Rev. 5, Release 5.2.0 (Aug 27, 2025) | control matrix | same |
| NIST SP 800-61 | Rev. 3 (April 2025) | vocabulary of the incident report | same ([publication](https://csrc.nist.gov/pubs/sp/800/61/r3/final)) |
| NIST IR 8477 | Feb 2024 | the relation word "supports" | same |
| OCSF | 1.10.0 (Nov 20, 2026), tag `v1.10.0` | names of event fields and nothing else | Apache-2.0. `schema.ocsf.io` disallows all crawlers in robots.txt: read the git tag |
| Sigma rules and correlation | specification 2.1.0, commit `ba9251aa` | rule format | public domain ([licence](https://github.com/SigmaHQ/sigma-specification/blob/main/LICENSE)) |
| RFC 9068, 8725, 9700 | | access token profile, JWT practice, OAuth security practice | IETF |
| CISA BOD 26-04 | June 10, 2026 | deadline table of module F | US government work |

Not used: SOC 2 criteria and ISO text are copyrighted; only identifiers could be named, and V1 does not name them.

## 3. Tools

| Tool | Version seen | Licence | Used for | Milestone |
|---|---|---|---|---|
| uv | 0.13.8 (installed) | Apache-2.0 or MIT | Python 3.13.18, packages, lock file | M0 |
| Docker Engine, Docker Desktop | CLI 29.4.0 (daemon off) | Desktop is free for personal and education use ([licence](https://docs.docker.com/desktop/setup/install/mac-install/)) | lab | M0 |
| FastAPI, uvicorn, pydantic | 0.165.0, 0.55.0, 2.14.4 | MIT, BSD-3-Clause, MIT | API shell | M1 |
| psycopg | 3.3.9, installed as `psycopg[binary]` (the slim image has no libpq) | LGPL-3.0-only | database | M1 |
| PyJWT, cryptography | 2.15.1 (no OSV record), 50.0.2 | MIT; Apache-2.0 or BSD-3-Clause | signature check | M1 |
| PostgreSQL | 18 | PostgreSQL licence | database | M1 |
| pytest, Hypothesis, Schemathesis | 9.2.0, 6.170.27, 4.34.4 | MIT, MPL-2.0, MIT | tests | M0, M1 |
| Ruff, PyYAML, httpx | 0.17.6, 6.0.4, 0.29.0 | MIT, MIT, BSD-3-Clause | lint, YAML, client | M0 |
| pySigma, SQLite backend | 2.2.0, 2.3.0 | LGPL-2.1-only, LGPL-3.0-only | comparison T4.22 | M4 |
| RSigma | 0.28.0 (Nov 24, 2026) | MIT | baseline BL2, fallback of SPEC 10.12 | M4 |
| Semgrep CE | 1.187.0 | engine LGPL-2.1; registry rules for internal use only, no redistribution ([rules licence](https://semgrep.dev/legal/rules-license/)) | own rules block, stock packs inform, with `--metrics off` (otherwise the CLI sends metrics when it fetches registry rules, [page](https://docs.semgrep.dev/metrics)) | M5 |
| CodeQL | code scanning default setup | free for public repositories; CLI terms ask for an OSI licence on the analysed code | informs | M5 |
| pip-audit, osv-scanner | 2.10.1, 2.7.1 | Apache-2.0 | dependencies | M5 |
| Syft, Grype | 1.57.2, 0.122.1 | Apache-2.0 | SBOM, image findings | M5 |
| Betterleaks, gitleaks | 1.10.1, 8.30.1 | MIT; gitleaks gets security patches only | secrets | M5 |
| zizmor | 1.33.1 | MIT | workflow audit | M5 |
| Keycloak | 26.8.2 (Nov 5, 2026; image about 264 MB) | Apache-2.0 | module A | A |
| Ollama with a 3 to 4 B model | installed; listens on `127.0.0.1` by default ([FAQ](https://docs.ollama.com/faq)) and stays there: `OLLAMA_HOST` is never set | per model | optional, module B, on files, outside the lab | B |
| OpenTofu | 1.13.11 | MPL-2.0 | module E. Terraform 1.17.2 is under the Business Source License 1.1, which allows this use | E |
| Checkov | 3.4.12 | Apache-2.0 | module E; it returned exit code 0 on a file it could not parse, so the job checks `parsing_errors` | E |
| Cloudsplaining | 0.9.1 | BSD-3-Clause | baseline of the path finder | E |
| Stratus Red Team | 2.38.2, commit `2e8d0132` | Apache-2.0 | logs (D); at most `cloudtrail-stop` live (E) | D, E |
| Atomic Red Team | commit `a0e3f9bc` (Nov 6, 2026); 424 Linux tests of 114 techniques (recounted Dec 1, 2026 from the repository's own index); 304 of them left by the filter parts of RULES-OF-ENGAGEMENT section 4 that the index can decide | MIT | filtered, then drawn tests in a throwaway virtual machine, read first and entered by the owner one at a time. The set also holds rootkits, downloads, tunnels and reboots: that is what the filter is for | D |
| auditd | Ubuntu package | GPL-2.0 | host events | D |
| OpenSCAP, ComplianceAsCode, Ansible | Ubuntu 24.04 STIG profile exists on the main branch | LGPL-2.1, BSD-3-Clause, GPL-3.0 | add-on G, defense | G |
| Splunk, OpenSearch Security Analytics | Splunk Enterprise does not support ARM and its free licence has no alerting; OpenSearch has an arm64 image (886 MB) and Sigma-based rules | proprietary; Apache-2.0 | add-on G, SOC: OpenSearch by default, listening on `127.0.0.1` only or on an offline machine, default passwords changed. Splunk's General Terms (May 2026, 1.2) forbid testing an Offering "for competitive purposes" or to test software that competes with it ([terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html), read Dec 1, 2026), so with Splunk no comparison with the own engine is run or printed | G |

The shell finds `cloudflared` on this Mac. It is not used, and `make lab-up` refuses while it runs.

## 4. Datasets

| Dataset | Size | Labels | Licence | May be redistributed | Used for, and not for |
|---|---|---|---|---|---|
| own seeded data | 600 invoices | known | MIT | yes | everything in V1 |
| own lab telemetry | [X] MB per lab day | truth files | MIT | yes, after scrubbing | V1 |
| AgentDojo recorded runs | one slice 8.4 MB; 36,679 run files in all (count of an earlier trial); code 0.1.35 | attack success, utility | MIT ([repository](https://github.com/ethz-spylab/agentdojo)) | yes, with notice | B: detection on others' runs. Remove the marker text first; the field `security` is true when the attack succeeded. The text was written to take over agents: parsed as data, never pasted into an agent session |
| Stratus detonation logs (AWS) | 36 techniques, 311 events, under 1 MB | by technique, old ATT&CK ids | Apache-2.0; anonymised with LogLicker ([pages](https://stratus-red-team.cloud/attack-techniques/list/)) | yes, with notice | D: rules on recorded cloud logs. 309 of 311 events carry `stratus` in the user agent: scrub, report with and without once |
| CAM-LDS | 7.41 GB in 36 files, Mar 4, 2026 | steps, 81 techniques | CC BY 4.0, cite the paper ([Zenodo 18861762](https://doi.org/10.5281/zenodo.18861762)) | yes, with attribution | D: auditd, Wazuh and Suricata alerts as baseline. Three scenarios, about 0.6 GB, logs only: nothing in it is executed. It contains no benign users: no false-alert rate from it |
| Event history of the lab account | 90 days, free | none | the owner's | **no**: private, only counts are published | E only: benign background for cloud rules, lookups at most 2 a second. An account of the owner's other products is never used for this, not even for reading; so module D prints no false-alert rate for cloud rules |
| flaws.cloud CloudTrail logs | 251,688,960-byte tar, 1,939,207 events, 2017 to 2020 | none | none stated; the page says all rights reserved | **no** | D: one written hunt and a volume figure. Never a false-alert rate: the author calls them "largely attacks within a simple AWS environment" ([post](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/)). The addresses are randomised: never treat one as an indicator. S3 and Lambda object events are not in it |
| SigmaHQ rules | commit `ddf1d4f8` (Nov 28, 2026), 58 AWS and 211 Linux rules | | Detection Rule License 1.1 | yes, with author, link and licence | D: baseline. Alerts must carry the rule's author |
| splunk/attack_data | over 9 GB in Git LFS, single files can be fetched; 61 AWS folders | by technique, old ids | Apache-2.0 | yes | D, optional |
| EPSS daily files | 2 to 3 MB each | | free, attribution asked for, no licence named | link, not copy | F |
| CISA KEV | 1.9 MB, 1,810 entries on Nov 30, 2026 | | CC0 1.0; no CISA logo, no DHS seal ([licence](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt)) | yes | F |
| cvelistV5 snapshots | 422 to 518 MB each | | CVE terms of use (SPDX [cve-tou](https://spdx.org/licenses/cve-tou.html)): copies and derivatives with MITRE's copyright designation and the licence text. `CHECK:` the current page at cve.org | no: derived table only, with the notice | F, one at a time |
| CISA Vulnrichment | inside CVE records | SSVC points | CC0 1.0 | yes | F |
| pathfinding.cloud | 97 path files, 22 for IAM and STS alone (recounted Dec 1, 2026: 21 and 1); commit `b3f449e5` | | Apache-2.0, keep the notice | yes | E |

Breach data is never downloaded, for any purpose. Passwords, tokens and account numbers are generated.

## 5. Looked at and not used

| Thing | Why not |
|---|---|
| Honeypot, SIEM lab, Wazuh, ELK, Security Onion | the usual project; no ground truth |
| ZAP | Schemathesis in process covers the useful part |
| Trivy and its action | its tags were repointed in March 2026; not needed beside Grype |
| python-jose | open algorithm-confusion advisory on its last release, 3.5.0 (GHSA-3qf3-8w2g-rqmx in OSV, read Dec 1, 2026) |
| LocalStack, MinIO | archived; LocalStack needs a token |
| Kafka, Flink, Falco, Tetragon, osquery, Kubernetes | no part of the question needs them; osquery conflicts with auditd |
| AIT-LDS v2 | 130.6 GB, non-commercial licence |
| BOTSv3 | pre-indexed for Splunk; only with add-on G |
| ExCyTIn-Bench | 10 to 33 GB unpacked |
| VAmPI | a second, independent target would be good evidence, and it would need attack code for something that is not this target; left out of V1 |
| Microsoft Sentinel | 31-day trial, portal change on Mar 31, 2027, needs administrator rights |
| PMapper | does not import on Python 3.12 or later |
| CloudTrail Lake, Security Lake, Security Hub, AWS Config | closed to new customers, or not needed |
| FAIR, OSCAL authoring | FAIR: every input would be invented; OSCAL: NIST's files are used to validate identifiers, nothing is authored |
| Emerging Threats rules | licence page not readable by a script; `CHECK:` before use in add-on G |

## 6. Notices to reproduce

In the README and in every file that reproduces ATT&CK content:

> © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

First mention in a document that a reader sees: MITRE ATT&CK®. Any copy of ATT&CK content carries MITRE's copyright designation and the licence text of its terms page. The name is not used in the name of this project or of any part of it.

In every alert: `rule_author` and `rule_license` (Detection Rule License 1.1). In the README if used: "EPSS scores from FIRST.org" with the date; KEV from CISA under CC0 1.0; CAM-LDS with its paper (Landauer et al., 2026, [doi 10.1007/s10207-026-01318-x](https://doi.org/10.1007/s10207-026-01318-x)); Stratus Red Team and AgentDojo with their licence files; "This product uses the NVD API but is not endorsed or certified by the NVD" only if the NVD API is used (it is not planned).

## 7. Disk and memory

The Mac has 16 GB of memory and had 23 to 29 GiB free on the evening of Nov 30, 2026. Plan on 20.

| Thing | Disk |
|---|---|
| images: database, application | under 1 GB unpacked |
| Semgrep, Schemathesis and the rest of the virtual environments | about 1.5 GB |
| ATT&CK, ATLAS, NIST, ASVS | 62 MB (not committed; fetched) |
| V1 telemetry and results | under 1 GB |
| module A | 0.7 GB; B 0.1 GB (plus 2 to 3 GB for an optional local model); D 1 GB; E small; F one snapshot at a time, 1 GB while unpacking |

Docker Desktop: 4 GB of memory, 20 GB disk limit. `make lab-up` refuses under 5 GB free.

## 8. Records to fill

| Row | Value | Command |
|---|---|---|
| date pins were refreshed | [X] | |
| Python, uv, Docker Engine, compose versions | [X] | `make env` |
| image digests, platform | [X] | `docker buildx imagetools inspect` |
| package versions | [X] | `uv.lock` |
| action commit hashes and where they were read | [X] | first session |
| ATT&CK, ATLAS, CSF, SP 800-53, ASVS hashes | as in section 1, or new | `make verify-sources` |
| RSigma and pySigma versions on the first day of M4 | [X] | |
| scanner database dates | [X] | `results/env-*.json` |
| second machine for module D: processor, memory, virtualisation | [X] | before module D |

## 9. Still to check

| Item | How |
|---|---|
| Docker Desktop on this Mac honours gateway mode `isolated` | M1.4, SPEC 4.6 |
| row-security table of SPEC 5.4 on PostgreSQL 18 | M1, T1.01 to T1.05 |
| whether GitHub offers the workflow lockfile for this repository (what it covers is in TESTING section 7) | first session, [concept](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles) |
| the database container as user 70 with all capabilities dropped and a read-only root; the volume path of version 18 | M1.1, SPEC 4.2 |
| what CodeQL default setup reports as analysed | M5 |
| the RSigma release that is current on the first day of M4: late events | M4 |
| the next ATT&CK release (they come in April and October) | first day of M4; re-pin or stay and say so |
| the current terms page of cve.org (its repository names no licence; SPDX records the text as cve-tou, read Dec 1, 2026); OWASP page licences (genai.owasp.org prints CC BY-SA 4.0, the API Top 10 page printed none) | before use |
| S3 event types added to CloudTrail data events from Dec 21, 2026 | module E |
