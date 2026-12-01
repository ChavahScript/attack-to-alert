# Security

**This repository contains deliberately weak code. Do not deploy it.**

## What is weak on purpose

- `weak/` holds small patches, each of which breaks one security control of the demo API. They exist to test detection and audit evidence. They are described in [docs/SPEC.md](docs/SPEC.md) section 8.
- Files under `rules/semgrep/tests/`, `tests/interlock/bad/` and `tests/engine/mutants/` are bad on purpose.
- Fixtures may name a vulnerable package version. Nothing installs it.
- Strings that start with `CANARY` or `FAKE` are not secrets.

`main` without patches is meant to be correct for its purpose, which is a lab. It has no login page, no TLS, no passwords and no users. It is not a product.

There is no image of a weak build in any registry, and there never will be. If you find one, it is not from here.

## Do not

- deploy any of this, weak or fixed, on an address others can reach;
- run a patched tree outside the isolated lab network that `make lab-up` creates and checks (tests run it in-process and listen nowhere);
- run the workflows of a fork on a self-hosted runner;
- use the scenarios against anything but your own copy. They know only this API and will not work elsewhere.

Rules for running it: [RULES-OF-ENGAGEMENT.md](RULES-OF-ENGAGEMENT.md).

## Reporting

| You found | Please |
|---|---|
| a weakness in `main` that no patch and no document mentions | report it privately through GitHub's "Report a vulnerability" on this repository (`CHECK:` switch it on before the first push: [GitHub](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository)). Thank you: it will be fixed, added to the threat model with your words, and credited if you like |
| a way in which the lab could be reached from outside, or a scenario could leave it | the same, and it goes first |
| a credential that looks real | the same, at once |
| that a patch in `weak/` introduces a vulnerability | nothing: that is what it is for |
| a vulnerability in a library used here | report it to that library's project, not here |

One person answers, usually within a week. There is no bounty. Please do not open a public issue for the first three.

## Supported versions

Only the latest release and `main`. Frozen releases (`rules-freeze-*`) are kept unchanged on purpose and are not fixed.

## Supply chain

Third-party actions are pinned to full commit hashes; jobs have no secrets; packages are locked with hashes; every scanner must prove that it scanned something ([docs/TESTING.md](docs/TESTING.md) section 7). Accepted findings, with owner and expiry, are in `suppressions.yaml`.

## No warranty

Provided as is, for learning. Not an audit, not a certification, not advice.
