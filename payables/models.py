"""Request and answer models (SPEC 5.8). Every request model forbids unknown fields."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import Path, Query
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator


def _no_nul(value: str) -> str:
    # PostgreSQL text cannot hold NUL, and a lone surrogate is no UTF-8.
    if "\x00" in value:
        raise ValueError("NUL is not allowed")
    value.encode("utf-8")
    return value


Text = Annotated[str, AfterValidator(_no_nul)]
ObjectId = Annotated[Text, Path(min_length=1, max_length=100)]
Search = Annotated[Text, Query(max_length=100)]
Page = Annotated[int, Query(ge=1, le=1000)]
Role = Literal["clerk", "approver", "admin", "auditor"]
Cents = Annotated[int, Field(strict=True, ge=1, le=10**12)]
Memo = Annotated[Text, Field(min_length=1, max_length=1000)]
ShortText = Annotated[Text, Field(min_length=1, max_length=100)]


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")


class InvoiceCreate(Request):
    vendor_id: ShortText
    amount_cents: Cents
    memo: Memo


class InvoiceEdit(Request):
    amount_cents: Cents | None = None
    memo: Memo | None = None

    @model_validator(mode="after")
    def _something(self) -> InvoiceEdit:
        if self.amount_cents is None and self.memo is None:
            raise ValueError("nothing to change")
        return self


class BankChangeCreate(Request):
    account_token: ShortText


class RolesSet(Request):
    roles: Annotated[list[Role], Field(max_length=4)]

    @model_validator(mode="after")
    def _once(self) -> RolesSet:
        if len(set(self.roles)) != len(self.roles):
            raise ValueError("a role is named twice")
        return self


class Invoice(BaseModel):
    id: str
    vendor_id: str
    amount_cents: int
    memo: str
    state: str
    touched_by: list[str]
    approved_by: str | None
    version: int


class InvoicePage(BaseModel):
    items: list[Invoice]
    page: int


class Vendor(BaseModel):
    id: str
    name: str
    account_token: str
    frozen: bool


class BankChange(BaseModel):
    id: str
    vendor_id: str
    account_token: str
    state: str
    touched_by: list[str]
    approved_by: str | None


class Link(BaseModel):
    url: str
    expires_at: int


class UserRoles(BaseModel):
    id: str
    roles: list[str]


class Revoked(BaseModel):
    id: str
    sessions: int


class AuditPage(BaseModel):
    items: list[dict[str, Any]]
    page: int


class Error(BaseModel):
    error: str
    request_id: str


class Health(BaseModel):
    status: str
