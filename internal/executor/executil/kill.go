package executil

// Exit codes of KillScript.
const (
	ExitSurvivors    = 1   // processes outlived SIGKILL
	ExitNothingFound = 10  // no process carried the marker
	ExitMissingTools = 127 // sh could not find tr or grep
)

// KillScript kills every process whose environment holds the marker given as
// $1. A full scan of /proc costs a tr|grep pipeline per process, so it runs
// once up front and once more after the known processes are gone (to catch
// children forked in between); in between, only the known pids are re-checked.
// Every kill is preceded by a marker check, so a reused pid is never signalled,
// and zombies (whose environment is unreadable) count as gone. Rounds 0-19
// send SIGTERM, rounds 20-29 SIGKILL, 0.1s apart. Exit codes: 0 all gone,
// ExitNothingFound no process had the marker, ExitSurvivors something
// outlived SIGKILL, ExitMissingTools tr or grep is missing.
const KillScript = `M="$1"
command -v tr >/dev/null 2>&1 && command -v grep >/dev/null 2>&1 || exit 127
has_marker() { tr '\0' '\n' < "/proc/$1/environ" 2>/dev/null | grep -qx "$M"; }
scan() {
  pids=
  for d in /proc/[0-9]*; do
    p=${d#/proc/}
    [ "$p" = "$$" ] && continue
    has_marker "$p" && pids="$pids $p"
  done
}
recheck() {
  alive=
  for p in $pids; do has_marker "$p" && alive="$alive $p"; done
  pids=$alive
}
scan
[ -z "$pids" ] && exit 10
i=0
while [ $i -lt 30 ]; do
  if [ $i -lt 20 ]; then kill -TERM $pids 2>/dev/null; else kill -KILL $pids 2>/dev/null; fi
  sleep 0.1 2>/dev/null || sleep 1
  recheck
  if [ -z "$pids" ]; then
    scan
    [ -z "$pids" ] && exit 0
  fi
  i=$((i+1))
done
exit 1`
