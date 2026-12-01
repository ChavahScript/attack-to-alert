# Engineering log

Newest entry at the bottom. Written on the day. Only what is true. A number stands with the command that printed it. No personal details, serial numbers, network names or account ids.

## Template

```text
### YYYY-MM-DD  task Mx.y
Changed:
Ran (command -> last line of output):
Numbers (value, command):
Found and fixed:
Not checked:
Open questions:
```

Session line, written by the owner when a lab was started:

```text
ROE  YYYY-MM-DD  window ok: yes|no  network: offline|private  tunnels: none|...  weak build: none|row  stopped by: time|owner|rule ...
```

Freezes and openings:

```text
FREEZE   YYYY-MM-DD  name: tests-freeze-1 | budget-1 | rules-freeze-1 | tests-freeze-2  hash:  where:
HELDOUT  YYYY-MM-DD  set:  hashes:  session record hash:
OPENED   YYYY-MM-DD  set:  hash of rules and engine:  by command:
```

Faults found by fuzzing, comparison, review, a held-out row or an outside attack:

```text
FAULT  YYYY-MM-DD  found by:  smallest input:  cause:  fixed in:  test added:
```

## Entries

### 2026-12-01  before M0

Changed: first repository state. The specification and its companion documents were drafted on Nov 30, 2026. On Dec 1 they were checked against primary sources and the worked examples were recomputed. The documents were then put into their public form; the quick table (SPEC 11.7) was added and offline became the default for lab runs.

Recomputed and equal, with separate scratch programs outside this repository: GX01 to GX60, LX01 to LX12, TX01 to TX32, KX01 to KX09, HX01 to HX12, the authorization counts (110,592 cases, 480 allowed), all MAC, hash and digest vectors, DX01 to DX21 and DX25 to DX28, the MX and CX rows, SX, RX, VX and trace examples, the statistics of SPEC 11.5, the sums of rows. The hashes of DATA-AND-TOOLS section 1 from new downloads (RSigma: the release page and an earlier copy). Every ATT&CK, ATLAS, CWE, CSF, SP 800-53, ASVS and OWASP identifier. Row security on a throwaway PostgreSQL 16.13. RSigma 0.28.0 and pySigma on the matcher, condition and window rows.

Found and fixed, first check: the scaffold (`uv sync` failed with `--package`); exit codes through make; a token of the wrong client in S04 a; a containment measure that counted any refusal; a changed digest counted as noticed evidence; a drift that could never be cleared; control alerts before the attack counted as false; sources without a place for their events; an audit deletion after reading that nobody would see; a contradiction between list queries and row security; a planted bad case that could not tell EB1 from a working check; an evasion measure on a build that refuses nothing; an insert with an empty tenant; one shared group on a flood; a bucket-policy call and an RCP in the AWS stage; a presigned-link scenario AWS already stops; the order of the outside attacks and the freeze; weak builds said to run unattended.

Found and fixed, second check (safety, law, wording): a signed scope could name any private network, any limit and any window (now ceilings, GX53 to GX60); an image without a build name passed the interlock; the development profile had no lint (CL13); nothing tested the way out of the lab, the watchdog or the kill file; the network question could be answered by a pipe; 18 runs of the outside attacks are 6 attacks, so intervals count attacks.

Checked by a scratch script: every relative link, anchor, section reference and test id of the public files resolves (0 broken); every row of the guard, interlock, token, key, authorization, matcher, condition, engine, hit, status, residual, path-finder, policy and coverage tables is byte for byte the one that was recomputed (LU2 lost a remark about this machine).

Not checked by anyone: anything that needs Docker (Docker Desktop's isolated gateway mode, the database container with all capabilities dropped, the volume path of version 18); row security on PostgreSQL 18; DX22 to DX24, LX13 to LX15, KX10 and KX11 by a second program; CAM-LDS sizes; the AgentDojo counts; the list in docs/DATA-AND-TOOLS.md section 9; the time estimate of the quick table; anything in AWS or on GitHub's side.

Built: nothing. Measured: nothing. The rules of engagement are not signed, so nothing may be attacked.

Open questions: whether the deny rules of T0.14 are in place before the first build session; docs/DATA-AND-TOOLS.md section 9.
