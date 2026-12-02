#!/usr/bin/env bash
# Publish the CIPNFT website to a web server over SSH.
#
#   deploy/server/publish.sh user@host:/var/www/cipnft [--config FILE] [--with-admin] [--keep PATH]... [--dry-run]
#
# Assembles the site with build_site.py into a temporary folder, then copies it with rsync.
# New and changed files appear only after all of them have arrived (--delay-updates), and files
# that no longer belong to the site are removed after that (--delete-delay). Hidden files and
# folders at the top of the destination, such as .well-known/ and .htaccess, are left alone, and so
# is every PATH given with --keep (relative to the destination, such as robots.txt; repeatable).
# Run with --dry-run first: it lists every change, deletions as "*deleting", and changes nothing.
# Needs python3, rsync and ssh access.
set -euo pipefail

here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
dest="${1:-}"
[ -n "$dest" ] && [ "${dest#-}" = "$dest" ] || { echo "Usage: $0 user@host:/var/www/cipnft [--config FILE] [--with-admin] [--keep PATH]... [--dry-run]" >&2; exit 2; }
shift

build_args=()
rsync_args=()
dry=0
while [ $# -gt 0 ]; do
  case "$1" in
    --config) [ $# -ge 2 ] || { echo "--config needs a file" >&2; exit 2; }; build_args+=(--config "$2"); shift 2 ;;
    --with-admin) build_args+=(--with-admin); shift ;;
    --keep) [ $# -ge 2 ] && [ -n "$2" ] || { echo "--keep needs a path" >&2; exit 2; }
            rsync_args+=("--exclude=/${2#/}"); shift 2 ;;
    --dry-run) rsync_args+=(--dry-run); dry=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
command -v rsync >/dev/null || { echo "rsync is required" >&2; exit 1; }

work="$(mktemp -d)"
cleanup() { [ -n "${work:-}" ] && [ -d "$work" ] && rm -rf -- "$work"; }
trap cleanup EXIT

python3 "$here/build_site.py" "$work/site" ${build_args[@]+"${build_args[@]}"}
rsync -rlptz --checksum --delete-delay --delay-updates --exclude='/.*' --chmod=D755,F644 --itemize-changes ${rsync_args[@]+"${rsync_args[@]}"} "$work/site/" "$dest/"
if [ "$dry" -eq 1 ]; then
  echo "Dry run: nothing was changed on $dest"
else
  echo "Published to $dest"
fi
