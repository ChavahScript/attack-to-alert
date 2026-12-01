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

## Counts

`make engine-diff`, 1,000 streams for each kind and row, seeded, on Dec 1, 2026 (`results/engine-diff.json`). Synthetic streams of 1 to 14 events with ties, exact window lengths and windows of 5 to 300 s: the numbers show which kinds of delivery cost something, and are no rate for any real system. A match is an episode of the oracle; cells are missed, false. Bins are given the whole set, so delivery does not change what they miss.

| Delivery: kind | Matches | engine | engine before backfill | BL1 time bins | BL2 RSigma |
|---|---|---|---|---|---|
| in order: event_count | 1539 | 0, 0 | 0, 0 | 85, 0 | 0, 0 |
| in order: value_count | 1191 | 0, 0 | 0, 0 | 109, 0 | 0, 0 |
| in order: temporal_ordered | 512 | 0, 0 | 0, 0 | 97, 0 | 0, 0 |
| 1 s delay, random: event_count | 1520 | 0, 0 | 0, 0 | 86, 0 | 0, 0 |
| 1 s delay, random: value_count | 1041 | 0, 0 | 0, 0 | 112, 0 | 0, 0 |
| 1 s delay, random: temporal_ordered | 457 | 0, 0 | 0, 0 | 89, 0 | 0, 0 |
| 15 percent late by 60 to 300 s: event_count | 1454 | 0, 0 | 84, 0 | 107, 0 | 38, 47 |
| 15 percent late by 60 to 300 s: value_count | 1564 | 0, 0 | 77, 0 | 89, 0 | 43, 32 |
| 15 percent late by 60 to 300 s: temporal_ordered | 506 | 0, 0 | 43, 0 | 105, 0 | 38, 16 |
| worst order within the allowed lateness: event_count | 1269 | 0, 0 | 0, 0 | 101, 0 | 1, 13 |
| worst order within the allowed lateness: value_count | 1111 | 0, 0 | 0, 0 | 76, 0 | 5, 3 |
| worst order within the allowed lateness: temporal_ordered | 371 | 0, 0 | 0, 0 | 67, 0 | 31, 0 |

The engine row holds after backfill at the end of the stream; "before backfill" is what it knows without it. RSigma has no backfill to switch on. The next release may close its gaps; then the result is parity.
