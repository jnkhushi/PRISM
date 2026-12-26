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
  # Left behind when the server stopped in the middle of a backup.
  find /backups -name '.partial*' -mmin +1440 -delete || true
  # A file of its own, so that a backup by hand and the daily one can overlap.
  partial="$(mktemp /backups/.partial.XXXXXX)"
  trap 'rm -f "$partial"' EXIT
  pg_dump --format=custom --file="$partial"
  pg_restore --list "$partial" >/dev/null
  mv "$partial" "/backups/${name}"
  find /backups -name 'prism-*.dump' -mmin "+$((BACKUP_KEEP_DAYS * 1440))" -delete \
    || echo "expired backups could not be deleted" >&2
  echo "backup written: ${name}"
}

if [ "${1:-}" = "--once" ]; then
  backup_once
  exit 0
fi

while true; do
  # In its own process, because Bash ignores "set -e" inside a function called with || or if:
  # a failed dump would be kept as a good one, and older backups deleted.
  if ! /bin/bash "$0" --once; then
    echo "BACKUP FAILED; earlier backups are kept; trying again in an hour" >&2
    sleep 3600
    continue
  fi
  # A fresh backup within the last 23 hours means today's is done.
  while [ -n "$(find /backups -name 'prism-*.dump' -mmin -1380 -print -quit)" ]; do
    sleep 900
  done
done
