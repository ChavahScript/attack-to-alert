# Where other engines answer differently

Compared on Dec 1, 2026: RSigma 0.28.0 (Nov 24, 2026, the newest release on that day), pySigma 2.2.0 with its SQLite backend 2.3.0. The definition is docs/SPEC.md sections 10.2 to 10.4; `engine/oracle.py` is its code. A row here is a difference, not a fault: where Sigma says nothing, every engine had to choose.

Each row with a test is asserted in `tests/engine/test_others.py`, so a release that closes it turns a test red. Counts: `make engine-diff`, copied into `results/engine-diff.json`.

## Same on every row and stream

| What | Result |
|---|---|
| DX01 to DX05, DX08 to DX12 and DX31 of SPEC 10.10 | RSigma gives the same firing points |
| 3,000 streams in order, three kinds of correlation | RSigma: 0 differences in firing points. SQLite: 0 for counts; for ordered rules only in groups with equal times |

## RSigma 0.28.0

| Row | Definition | RSigma | Test |
|---|---|---|---|
| late events | not part of the meaning | decides by arrival order; missed and false matches in part 2 of `make engine-diff` | |
| equal times that arrive in the wrong order (ordered rule) | in order, fires | fires only because it looks again at the next event; see the next row | T4.21 |
| an ordered rule after it was met | fires at events of the last step | also repeats the alert at an earlier step while the whole chain is in the window | `test_rsigma_repeats_an_ordered_alert_at_an_earlier_step` |
| distinct values: a null or an empty text | adds no value | counts it as a value; a missing field adds none. R08 fires on its own look-alike (a session with one client and one event without) | `test_rsigma_counts_null_and_empty_as_values` |
| MX17: `gte` on the text `404` | no match | compares it as a number | `test_rsigma_matcher_and_conditions` |
| MX26: `fieldref` with `neq`, one field missing | no match | matches | same |
| MX35: `false` against 0 | no match | matches | same |
| MX29, MX30, MX36, CX17: keyword search, `re`, `all` with one value, `2 of` | load error | accepted | same |
| CX13 to CX16, CX18 to CX20 | load error | the rule is skipped with a warning, exit code 0 | same |
| absence, silence | `x-absence`, `x-silence` | no such form | |

## pySigma 2.2.0, SQLite backend 2.3.0

| Row | Definition | SQLite | Test |
|---|---|---|---|
| ordered steps with equal times (DX10) | in order, fires | needs strictly increasing times; every lost match is of this kind | T4.22 |
| an ordered rule after it was met | fires at events of the last step | also repeats the alert at an earlier step | T4.22 compares times of the last step |
| groups and distinct values that differ in case only | two | one | `test_pysigma_folds_the_case_of_groups_and_values` |
| text in a selection | case-insensitive | `=`, so case matters, in a value without `_` or a wildcard | |
| MX26 | no match | `NOT COALESCE(a=b, 0)` matches when a field is missing | |
| absence, silence | `x-absence`, `x-silence` | no such form: the outer document of R04, R10 and R11 is refused, their steps load | `test_rules_load_in_pysigma` |

## Fixed time bins

`evalkit/bins.py` (baseline BL1) is ours and holds what the rules do that pySigma's Splunk backend writes; no Splunk product was run. A minimal burst of length b is missed with probability b divided by the bin length (T4.23).
