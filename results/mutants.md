# Generated mutants of the authorization module

Made by `make mutants` (`tools/mutate_authz.py`, SPEC 7.7). Not edited by hand.

324 mutants, 319 killed, 5 survived, of which 5 are explained below.

| Kind | Mutants | Killed |
|---|---|---|
| None replaced | 12 | 12 |
| and/or flipped | 12 | 12 |
| comparison flipped | 21 | 21 |
| condition is False | 15 | 15 |
| condition is True | 15 | 15 |
| entry removed | 14 | 14 |
| guard dropped | 14 | 14 |
| left operand only | 5 | 3 |
| member removed | 15 | 14 |
| not dropped | 4 | 4 |
| operand dropped | 25 | 25 |
| right operand only | 5 | 5 |
| role added | 12 | 12 |
| role replaced | 12 | 12 |
| text emptied | 65 | 65 |
| text replaced | 71 | 69 |
| truth value flipped | 7 | 7 |

| First test that failed | Mutants |
|---|---|
| `test_exhaustive.py::test_t2_02_no_mismatch` | 273 |
| `test_examples.py::test_t2_01_examples` | 22 |
| `test_properties.py::test_t2_04_ap2_no_principal_or_no_resource` | 7 |
| `test_exhaustive.py::test_t2_02_each_scope_alone` | 4 |
| `test_examples.py::test_t2_01_defaults_of_the_interface` | 3 |
| `test_exhaustive.py` | 2 |
| `test_examples.py::test_t2_11_each_refusal_alone` | 2 |
| `test_properties.py::test_t2_04_ap2_a_value_of_another_type_is_never_an_exception` | 2 |
| `test_properties.py::test_t2_04_ap2_a_missing_fact_is_a_refusal_where_it_decides` | 2 |
| `test_properties.py::test_t2_04_ap2_an_action_of_another_type` | 1 |
| `test_properties.py::test_t2_04_ap2_a_role_change_of_nobody` | 1 |

## Survivors

- `_set`, text replaced: `''` becomes `'mutant'`. The texts differ only in which name stands for nobody. No role and no action has it, and a caller without a name was refused before.
- `_set`, left operand only: `frozenset | set` becomes `frozenset`. Only a plain set is treated differently, and it becomes a refusal. The interface of SPEC 7.1 has frozensets, so no test may ask for either answer.
- `_set`, left operand only: `frozenset({unknown}) - {''}` becomes `frozenset({unknown})`. The texts differ only in which name stands for nobody. No role and no action has it, and a caller without a name was refused before.
- `_set`, member removed: `{''}` becomes `set()`. The texts differ only in which name stands for nobody. No role and no action has it, and a caller without a name was refused before.
- `_set`, text replaced: `''` becomes `'mutant'`. The texts differ only in which name stands for nobody. No role and no action has it, and a caller without a name was refused before.
