# ruff: noqa
"""Models that do not, and an answer model."""

from pydantic import BaseModel, ConfigDict


class ThingEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str


class Thing(BaseModel):
    id: str
    name: str
