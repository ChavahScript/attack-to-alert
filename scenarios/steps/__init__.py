"""The steps of each scenario. They speak to a `Lab` and to nothing else."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from scenarios.steps import s01, s02, s03, s04, s05, s06
from scenarios.steps.base import Attack


@dataclass(frozen=True)
class Phase:
    """One part of a run, and its container: the address tells people and attacker apart."""

    name: str
    container: str
    step: Attack


PEOPLE, ATTACKER, FURTHER = "harness", "harness2", "harness3"
# What only the owner's machine can do, between two phases: the deletion of S06 in the API container.
IN_API = "in_api"


def _attack(step: Attack) -> tuple[Phase, ...]:
    return (Phase("attack", ATTACKER, step),)


def _twin(step: Attack) -> tuple[Phase, ...]:
    return (Phase("twin", PEOPLE, step),)


ATTACKS: Mapping[str, tuple[Phase, ...]] = {
    "S01a": _attack(s01.by_id),
    "S01b": _attack(s01.by_search),
    "S02a": _attack(s02.edit_then_approve),
    "S02b": _attack(s02.jump_the_state),
    "S03": _attack(s03.promote_oneself),
    "S04a": _attack(s04.wrong_audience),
    "S04b": _attack(s04.revoked_session),
    "S05": (Phase("prepare", PEOPLE, s05.prepare), *_attack(s05.use_stolen_token)),
    "S06a": (Phase("before", ATTACKER, s06.actions), Phase("after", ATTACKER, s06.go_on)),
    "S06b": (Phase("before", ATTACKER, s06.actions), Phase("after", ATTACKER, s06.go_on)),
}
TWINS: Mapping[str, tuple[Phase, ...]] = {
    "S01a": _twin(s01.twin),
    "S01b": _twin(s01.twin),
    "S02a": _twin(s02.twin),
    "S02b": _twin(s02.twin),
    "S03": _twin(s03.twin),
    "S04a": _twin(s04.twin_expired),
    "S04b": _twin(s04.twin_signs_in_again),
    "S05": (
        *_twin(s05.twin),
        Phase("twin2", ATTACKER, s05.twin_next_address),
        Phase("twin3", FURTHER, s05.twin_next_address),
    ),
    "S06a": _twin(s06.twin),
    "S06b": _twin(s06.twin),
}


def phase(attack: str, name: str) -> Phase:
    for found in (*ATTACKS[attack], *TWINS[attack]):
        if found.name == name:
            return found
    raise KeyError(f"{attack} has no phase {name}")
