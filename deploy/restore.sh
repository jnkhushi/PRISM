#!/bin/bash
# Restore a backup into a NEW database and report what is in it. It never touches the live one.
#   docker compose ... exec backup /bin/bash /restore.sh prism-20261214T030000Z.dump prism_restore
# docs/RUNBOOK.md explains how to switch PRISM to the restored database afterwards.
set -euo pipefail

file="/backups/${1:?usage: restore.sh <file in /backups> <new database name>}"
target="${2:?usage: restore.sh <file in /backups> <new database name>}"
if [ "$target" = "prism" ]; then
  echo "refusing to restore over the live database; choose another name" >&2
  exit 1
fi
# Access rules in the backup name these roles; a brand-new server does not have them yet.
for role in prism_api prism_worker; do
  psql --dbname=postgres --quiet --command="DO \$\$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '$role') THEN CREATE ROLE $role NOLOGIN; END IF;
    END \$\$"
done
createdb "$target" # fails if it already exists
pg_restore --exit-on-error --no-owner --dbname="$target" "$file"
psql --dbname="$target" --tuples-only --command="
  SELECT 'schema version: ' || version_num FROM alembic_version
  UNION ALL SELECT 'workspaces: ' || count(*) FROM workspaces
  UNION ALL SELECT 'reviews: ' || count(*) FROM audits
  UNION ALL SELECT 'findings: ' || count(*) FROM findings"
