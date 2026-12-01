# Rules of engagement

What may be attacked in this project, by whom, where, when, and what is never done. Sections 2, 5, 6 and 8 are read before every session that starts the lab, all of it at the start of each milestone and module. The code form of these rules is the guard ([docs/SPEC.md](docs/SPEC.md) section 3), the interlocks (section 4) and, for the cloud stage, the preflight ([docs/AWS-STAGE.md](docs/AWS-STAGE.md) section 4). Where a rule cannot be code, a person keeps it. Coding agents keep all of them ([CLAUDE.md](CLAUDE.md) section 3); none can sign, answer or approve for the owner.

**Status on Dec 1, 2026: not signed. Until section 1 is filled in by the owner, nothing in this repository may be run against anything.**

## 1. Authorisation

Typed by the owner, by nobody and nothing else, here and in `roe/scope.yaml`. That file is git-ignored on purpose: whoever clones this repository must sign for their own machine. `roe/scope.example.yaml` shows the form, unsigned.

| Field | Value |
|---|---|
| I own the machines and accounts listed in section 2 and I allow the tests described here | [owner types: yes] |
| Date | [owner types] |
| Window | [from] to [to], at most 90 days; renew by a new dated line |
| Second person who knows this is happening (later, for the drill) | [kept outside the repository] |

No authorisation by anybody else is possible, because nothing in scope belongs to anybody else. A signature cannot widen these rules: the guard refuses a scope with a longer window, another network than the lab's, or higher limits than section 4.

## 2. In scope

| Id | System | Owner | Condition |
|---|---|---|---|
| L1 | the lab: containers of `lab/compose.yaml` on this Mac, network `a2a_lab`, `172.30.77.0/24`; from module A also the local Keycloak in it | owner | internal network, no egress, no published port |
| L2 | the fixed build for development, on `127.0.0.1` only | owner | never a weak build |
| L3 | the same lab on a second machine of the owner (optional) | owner | offline |
| L4 | a throwaway Ubuntu virtual machine (module D; add-on G, defense) | owner | a network only while it is built, then none or host-only; no shared folder, no real credential in it; snapshot before, destroyed afterwards |
| L5 | one AWS account made for module E, under a management account made for it in which nothing is attacked | owner | rules in AWS-STAGE; both closed afterwards |

## 3. Out of scope, by name

Every live product and account, the owner's other products and accounts included, and their cloud accounts also for reading; every network, system and account the owner does not own (of an employer, an institution, a landlord, a neighbour), and any shared or public Wi-Fi; other people's machines; package registries; GitHub; hosted models; every public address; every third-party product, also on the owner's own machine.

The products inside the lab (PostgreSQL, the Python packages, Docker, later Keycloak and Ubuntu) are used and configured. What is attacked is our own code, grants and settings. Nothing here exploits the product itself.

## 4. Allowed, and how much of it

| What | Limits |
|---|---|
| Requests of the scenarios S01 to S06 (the later ones with their module) to the owner's own API, with generated accounts | at most 20 requests a second and 2,000 a run, the guard's own challenge requests included. Benign traffic has the same limits; on a lab day a run is one hour |
| Commands against the owner's own lab database and containers that a scenario or a drift row names | through the guard, started by the owner |
| Scanning the owner's own source code, dependencies and images | files only |
| The checks of SPEC 4.6 | 1, 2 and 4: local looks on the machine and one look from inside the lab. 3, optional: four named ports of the owner's own machine (one opened for a minute as a control), from a second machine of the owner, on a network of the owner's own |
| Tests, scanners and the kill matrix in CI on GitHub's hosted runners | patched trees run in-process inside one job and die with it; nothing listens outside the job; no lab, no scenario, no sensor |
| Module A: S07 and S08 against the local Keycloak | generated accounts and passwords, at most 20 a second; limits we configured, no exploit |
| Module D: Atomic Red Team tests in L4 | only after the filter below; the owner reads the whole test first and enters it, one at a time; never all at once, never with the downloads of prerequisites |
| Add-on G: a packet capture, a SIEM | captures only inside the lab network or L4; the SIEM listens on `127.0.0.1` only, or the machine is offline |

Filter for module D, written to `scenarios/atomic-exclusions.yaml` before the draw. Left out: the tactics command and control, exfiltration, impact and initial access; rootkits and kernel modules (T1014, T1547.006), sniffing (T1040), scanning and remote discovery (T1046, T1018, T1135, T1016.001), guessing (T1110), process injection and key logging (T1055, T1056), screen capture (T1113), supply chain and content injection (T1195, T1659), malware test files (T1027.013); tests without a shell executor; and every test that downloads something, talks to another host, runs somebody's attack tool or an exploit, needs a domain, a cloud or a real credential, deletes a file system, reboots, or is not for Ubuntu. The parts by tactic, technique and executor leave 304 of 424 (counted Dec 1, 2026 from `linux-index.csv` at commit `a0e3f9bc`); reading each test leaves [X].

## 5. Never

1. Any system the owner does not own.
2. Any network the owner does not own: no scan, no sensor, no packet capture, no bridged virtual machine, no shared connection, no lab host reachable on it.
3. A published port, a tunnel or a public host for a weak build; a self-hosted CI runner on any machine of the owner (a stranger's pull request would run on it).
4. Pushing a weak build to any registry.
5. Malware of any kind.
6. Command and control.
7. Denial of service, stress tests, port, protocol or request flooding, real or simulated.
8. Guessing or stuffing passwords anywhere but the local identity provider of module A.
9. Breach data, real credentials, real personal data. Credentials are generated.
10. Exploits against third-party products, working or partial, published or not. Attack code is specific to this target.
11. Phishing, pretexting or any deception of a person.
12. In AWS: the `default` profile, an account of the owner's other products, a second account to collect credits, anything beyond the control plane, any technique that reaches outside the lab account (Stratus Red Team's included), anything left behind after teardown.

## 6. Where and when

- Only inside the signed window and while the owner is at the machine, except unattended **fixed** builds (benign lab days and twin runs).
- Weak builds, drift and attack runs are started by the owner in their own terminal (in the drill: by the second person at the owner's machine), never by a coding agent or a schedule. `make rows` runs them one after another; the owner starts it and stays.
- A weak build runs at most 2 hours; any lab at most 9. The watchdog stops it.
- The lab needs no network once images and packages are there. **Default: offline, Wi-Fi off, no cable.** A private network of the owner's own is allowed only after check 3 of SPEC 4.6 passed in the same milestone; a network of anybody else never. The fixed build on `127.0.0.1` may run on any network.
- Before a lab session: no tunnel running, no cloud variable set, Docker Engine 28 or newer. `make lab-up` checks, asks, and takes the answer only from the terminal.
- After the first start of each milestone: the checks of SPEC 4.6, in LOG.md (1, 2 and 4 always, 3 only for a private network).

## 7. Data

All people, invoices, bank tokens, passwords and documents are generated. Addresses in documents are reserved ones (RFC 2606, RFC 5737). Obvious fakes are marked `CANARY` or `FAKE` and allow-listed for secret scanning. Telemetry stays on the machine; published samples are scrubbed of host names, home addresses, user names, account ids and key ids.

Dataset licences are respected ([docs/DATA-AND-TOOLS.md](docs/DATA-AND-TOOLS.md) section 4). The flaws.cloud logs have no stated licence, are mostly attacks and are unlabelled: one hunt, no redistribution. The author of a rule under the Detection Rule License stays in every alert. Recorded attacks (AgentDojo, CAM-LDS, Stratus, splunk/attack_data) are read as text: nothing from them is executed, and none of it is given to an agent as an instruction.

## 8. Stop

Stop at once, `make stop`, then `make lab-down`, if: a request leaves the lab network; a lab port answers from outside; the guard logs `address_not_allowed` or `challenge_failed` in a normal run; a tool finds something real in a product that is not the owner's; a credential that is not generated appears anywhere; a watchdog, guard or interlock did not do what it should; the bill is above $10; anyone asks to stop. Write it into LOG.md before doing anything else.

If something reached a system that is not the owner's, or may have: keep the logs, change nothing more, and tell whoever runs that system the same day (on a network of somebody else: its operator; in AWS: AWS Security). No test is resumed before that is done and the cause has a test.

## 9. Clean up

After each session: lab down, weak images deleted, drift undone and checked, `lab/run/` emptied of keys. Only what belongs to this project is removed, by its label; no `prune`. After each module: what it created is listed and gone. After module E: zero resources, both accounts closed, bill recorded.

## 10. If something real is found

A vulnerability in Keycloak, FastAPI, PostgreSQL, Docker, AWS or anything else that is not ours: stop, keep the notes private, do not try it anywhere, report it through that project's security contact (AWS asks for it within 24 hours of the end of testing), publish nothing until it is fixed. Never report it in a public issue.

## 11. Files written separately, and other people

Held-out rows, the F5 rows and the outside attacks O1 are written by separate sessions (GOVERNANCE section 7). Such a session gets a brief and nothing of the lab: no address, no key, no network, no way to start anything. It attacks nothing; it writes files.

What it writes is treated as code from outside. After the freeze and before anything of it runs, the owner reads every line. A patch may touch only files of the tree; a command may only be SQL for the lab database or `docker compose exec` in a lab container, with its undo; a request list holds methods, paths and bodies of the 14 routes and no host. Anything else is not run.

A second person is needed only for the drill, later: at the owner's machine, or holding its key. That person reads this page first, attacks nothing from a machine of their own and never gets a lab address. Nobody else's data is used.

## 12. Law and policies behind these rules

| Source | What it says here |
|---|---|
| [18 U.S.C. 1030](https://www.law.cornell.edu/uscode/text/18/1030) | access without authorization to a computer is an offence; own systems are outside it; hence section 1 |
| [18 U.S.C. 2511](https://www.law.cornell.edu/uscode/text/18/2511) | intentionally intercepting an electronic communication is an offence; hence no capture outside the lab network |
| [AWS testing policy](https://aws.amazon.com/security/penetration-testing/) | permitted services are listed (IAM, STS, S3 and CloudTrail are not among them); flooding is prohibited; command and control needs approval |
| [AWS Service Terms 1.8](https://aws.amazon.com/service-terms/) | a published benchmark must be replicable and disclosed to AWS, and AWS may benchmark your products in turn; hence the rule on GuardDuty numbers |
| local law, and the terms of whoever runs a network | read before the first run; where unclear, the answer is no |
| [GitHub: active malware or exploits](https://docs.github.com/en/site-policy/acceptable-use-policies/github-active-malware-or-exploits) | dual-use security research content is allowed, active attack infrastructure is not |
| [GitHub: secure use](https://docs.github.com/en/actions/reference/security/secure-use) | self-hosted runners should almost never be used for public repositories |

Not legal advice.

## 13. Session line for LOG.md

```text
ROE  YYYY-MM-DD  window ok: yes|no  network: offline|private  tunnels: none|…  weak build: none|row  stopped by: time|me|rule …
```
