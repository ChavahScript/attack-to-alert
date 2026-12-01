"""Session validity and revocation in the database (SPEC 6.6)."""

from __future__ import annotations

from typing import Any

from psycopg import Connection

RECENT = 900


def session_valid(disabled: bool, iat: int, sessions_valid_after: int) -> bool:
    return not disabled and iat >= sessions_valid_after


def valid_after(now: int) -> int:
    """One second later, so that a token issued in the second of the revocation is refused."""
    return now + 1


def note_session(
    conn: Connection[Any], tenant: str, user: str, uid: str, iat: int, now: int
) -> None:
    conn.execute(
        "INSERT INTO session_seen (tenant, user_id, session_uid, iat, last_seen)"
        " VALUES (%s, %s, %s, %s, %s)"
        " ON CONFLICT (tenant, user_id, session_uid) DO UPDATE SET last_seen = excluded.last_seen",
        (tenant, user, uid, iat, now),
    )


def revoke_sessions(conn: Connection[Any], tenant: str, user: str, now: int) -> bool:
    """Refuse every token of this user issued up to now. False if there is no such user."""
    done = conn.execute(
        "UPDATE app_user SET sessions_valid_after = greatest(sessions_valid_after, %s)"
        " WHERE tenant = %s AND id = %s",
        (valid_after(now), tenant, user),
    )
    return done.rowcount == 1


def recent_sessions(conn: Connection[Any], tenant: str, user: str, now: int) -> list[str]:
    """Sessions seen in the last 900 s; one empty text if there were none.

    The empty one lets R11 tell "nothing to revoke" from "not carried out".
    """
    rows = conn.execute(
        "SELECT session_uid AS uid FROM session_seen"
        " WHERE tenant = %s AND user_id = %s AND last_seen >= %s ORDER BY session_uid",
        (tenant, user, now - RECENT),
    ).fetchall()
    return [_first(row) for row in rows] or [""]


def _first(row: Any) -> str:
    return row["uid"] if isinstance(row, dict) else row[0]
