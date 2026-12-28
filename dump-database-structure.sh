#!/bin/bash
set -e
mkdir -p database

echo "Saving database structure excluding data"
pg_dump -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" --schema-only --schema=firewall --file=database/schema.sql
echo "Saving database roles, you'll want to edit out all but loguser and fw_ingest"
pg_dumpall -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -l "$DB_NAME" --roles-only --no-role-passwords --file=database/logdb-roles.sql
echo "Creating database/database-grants.sql"
echo "
GRANT TEMPORARY, CONNECT ON DATABASE logdb TO PUBLIC;
GRANT CREATE, TEMPORARY, CONNECT ON DATABASE logdb TO loguser;
GRANT CONNECT ON DATABASE logdb TO fw_ingest;
" >  database/database-grants.sql
