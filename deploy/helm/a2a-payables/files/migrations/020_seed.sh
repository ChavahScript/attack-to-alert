#!/bin/sh
# Loads the seed made on the host by `python -m payables.seed`. Without one the tables stay empty.
set -eu
if [ -s /run/a2a/seed.sql ]; then
    psql -v ON_ERROR_STOP=1 -q -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f /run/a2a/seed.sql
fi
