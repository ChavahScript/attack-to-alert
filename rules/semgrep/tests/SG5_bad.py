# ruff: noqa
"""Models that take what they do not know."""

from pydantic import BaseModel, ConfigDict


class ThingEdit(BaseModel):
    name: str


class Loose(BaseModel):
    model_config = ConfigDict(extra="allow")
    name: str
