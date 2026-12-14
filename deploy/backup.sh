#!/bin/bash
# Daily database backup, run by the "backup" service. A backup is renamed into place only after
# pg_restore can read its table of contents, so a half-written file never looks like a good one.
#
# Backups contain customers' findings. Deleted data stays in them until they expire, which is
# why they are kept for BACKUP_KEEP_DAYS and no longer.
set -euo pipefail
umask 077

backup_once() {
  local name="prism-$(date -u +%Y%m%dT%H%M%SZ).dump"
  pg_dump --format=custom --file="/backups/.partial"
  pg_restore --list "/backups/.partial" >/dev/null
  mv "/backups/.partial" "/backups/${name}"
  find /backups -name 'prism-*.dump' -mmin "+$((BACKUP_KEEP_DAYS * 1440))" -delete
  echo "backup written: ${name}"
}

if [ "${1:-}" = "--once" ]; then
  backup_once
  exit 0
fi

while true; do
  backup_once || echo "BACKUP FAILED; trying again in an hour" >&2
  # A fresh backup within the last 23 hours means today's is done.
  while [ -n "$(find /backups -name 'prism-*.dump' -mmin -1380 -print -quit)" ]; do
    sleep 900
  done
  [ -e /backups/.partial ] && sleep 3600 || true
done
