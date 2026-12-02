#!/bin/sh
# Gives the login roles the generated passwords that are mounted into the database container only.
set -eu
for role in payables_app payables_respond collector_ro harness_ro; do
    file="/run/a2a/secrets/$role.password"
    if [ ! -s "$file" ]; then
        echo "missing password file for $role" >&2
        exit 1
    fi
    psql -v ON_ERROR_STOP=1 -q -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
        -v role="$role" -v secret="$(cat "$file")" <<'SQL'
ALTER ROLE :"role" PASSWORD :'secret';
SQL
done
