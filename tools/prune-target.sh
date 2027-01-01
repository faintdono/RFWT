#!/bin/sh
# Keeps only the build output of the latest builds under target/ and deletes
# the rest. macOS only (uses BSD stat).
#
#   tools/prune-target.sh            delete, print what was freed
#   tools/prune-target.sh --dry-run  print what would be deleted
#   tools/prune-target.sh --hook     for the Claude Code hook: reads the tool
#                                    call on stdin, does nothing unless the
#                                    command mentions cargo, prints nothing
#
# Cargo keeps one build copy per crate and per combination of features,
# profile and flags, in target/**/build/<crate>/<hash>/, and never deletes
# one. The compiler reads a copy's files whenever a build uses it, which
# updates their access time. So:
#
# 1. A build copy, of a workspace crate or a dependency, is kept only if a
#    build read or wrote it within PRUNE_WINDOW_MINUTES (default 60) of the
#    most recent build activity anywhere under target/. Everything else is
#    deleted. The window is measured from the latest activity, not from now,
#    so the latest builds survive a night without compiling.
# 2. Incremental caches follow the same rule.
# 3. Orphan object files: a compile that is killed part-way (cargo-leptos
#    restarts the build on every file change) leaves its *.rcgu.o files in the
#    copy's out/ folder. Objects older than the copy's last compile start are
#    never read again and are deleted from the copies that stay.
#
# Cargo rebuilds a deleted copy the next time that combination is built.
# Nothing is deleted while a compile is running, and a run stops as soon as
# one starts: cargo may already have decided that a copy is up to date.
set -u

mode=${1:-}
if [ "$mode" = "--hook" ]; then
  grep -q cargo || exit 0
  exec >/dev/null 2>&1
fi

root=$(cd "$(dirname "$0")/.." && pwd)
target=${CARGO_TARGET_DIR:-$root/target}
window=${PRUNE_WINDOW_MINUTES:-60}
[ -d "$target" ] || exit 0

busy() { pgrep -x '(cargo|rustc|clippy-driver|rustdoc)' >/dev/null; }
if busy; then
  echo "a compile is running; nothing deleted, run again when it has finished"
  exit 0
fi

# One run at a time; a lock left by a killed run expires after ten minutes.
lock=$target/.prune.lock
if ! mkdir "$lock" 2>/dev/null; then
  [ -n "$(find "$lock" -maxdepth 0 -mmin +10 2>/dev/null)" ] || exit 0
  rmdir "$lock" 2>/dev/null
  mkdir "$lock" 2>/dev/null || exit 0
fi
list=$lock/stale
trap 'rm -f "$list"; rmdir "$lock" 2>/dev/null' EXIT INT TERM

kb() { du -sk "$1" 2>/dev/null | cut -f1; }
freed=0

# Every file of every build copy and incremental cache with its access and
# modification time; per copy the latest of them; then the copies whose latest
# use is more than the window before the latest use overall.
find "$target" -type f \( -path '*/build/*/*/*' -o -path '*/incremental/*/*' \) -exec stat -f '%a %m %N' {} + 2>/dev/null |
  awk -v window="$window" '
    {
      t = ($1 > $2) ? $1 : $2
      path = $0; sub(/^[0-9]+ [0-9]+ /, "", path)
      if (match(path, /\/build\/[^\/]+\/[^\/]+\//)) unit = substr(path, 1, RSTART + RLENGTH - 2)
      else if (match(path, /\/incremental\/[^\/]+\//)) unit = substr(path, 1, RSTART + RLENGTH - 2)
      else next
      if (t > last[unit]) last[unit] = t
      if (t > newest) newest = t
    }
    END { for (u in last) if (last[u] < newest - window * 60) print u }
  ' > "$list"

# A compile that starts while this runs may already count on a copy listed
# here, so the check is repeated before every deletion.
stopped=
while IFS= read -r unit; do
  [ -d "$unit" ] || continue
  if busy; then stopped=1; break; fi
  freed=$((freed + $(kb "$unit")))
  if [ "$mode" = "--dry-run" ]; then echo "would delete $unit"; else rm -rf "$unit"; fi
done < "$list"

if [ -n "$stopped" ]; then
  echo "a compile started; stopped after freeing $((freed / 1024)) MB, run again when it has finished"
  exit 0
fi

# Crate folders left empty.
[ "$mode" = "--dry-run" ] || find "$target" -type d -path '*/build/*' -maxdepth 4 -empty -delete 2>/dev/null

# Orphan objects in the copies that stay.
for unit in "$target"/*/build/*/*/ "$target"/*/*/build/*/*/ "$target"/*/*/*/build/*/*/; do
  stamp=${unit}fingerprint/invoked.timestamp
  [ -f "$stamp" ] && [ -d "${unit}out" ] || continue
  [ -n "$(find "${unit}out" -name '*.rcgu.o' ! -newer "$stamp" -print -quit)" ] || continue
  busy && break
  before=$(kb "${unit}out")
  if [ "$mode" = "--dry-run" ]; then
    echo "would delete orphan objects in ${unit}out"
    freed=$((freed + $(find "${unit}out" -name '*.rcgu.o' ! -newer "$stamp" -exec du -k {} + | awk '{s+=$1} END {print s+0}')))
  else
    find "${unit}out" -name '*.rcgu.o' ! -newer "$stamp" -delete
    freed=$((freed + before - $(kb "${unit}out")))
  fi
done

if [ "$mode" = "--dry-run" ]; then word="would free"; else word="freed"; fi
echo "$word $((freed / 1024)) MB under $target"
