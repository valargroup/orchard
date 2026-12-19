#!/bin/zsh
# Measures each proof with and without the two bench changes.
#
#   run.sh <bin-dir> <out-dir>
#
# <bin-dir> holds the bench binaries the README builds: today-uniform,
# today-uniform_heap, note-uniform, note-uniform_heap and
# stages-hinoki_stages. Writes time.txt, heap.txt and stages-*.txt to
# <out-dir>.
#
# base    = the pinned Halo 2 as is, binding at 2^16 rows
# changed = EXP_DERIVE and, for the binding, EXP_ROWS=14
# derive  = EXP_DERIVE alone
B=${1:?bin dir}; out=${2:?out dir}; mkdir -p $out
export RAYON_NUM_THREADS=1
load() { uptime | sed 's/.*averages: //' }
# One timing process: label, binary, then env assignments.
t() { local label=$1 bin=$2; shift 2; echo "## $label load $(load)" >> $out/time.txt; env "$@" $B/$bin --bench 2>&1 | /usr/bin/grep -E "layout|sample|summary|slots|panicked|rror" | sed "s/^/$label | /" >> $out/time.txt }
# One heap process, same arguments.
h() { local label=$1 bin=$2; shift 2; env "$@" $B/$bin --bench 2>&1 | /usr/bin/grep -E "heap|slots|panicked|rror" | sed "s/^/$label | /" >> $out/heap.txt }
# One stage probe run: label, then env assignments.
s() { local label=$1; shift; env "$@" $B/stages-hinoki_stages --bench > $out/stages-$label.txt 2>&1; echo "exit=$?" >> $out/stages-$label.txt }

: > $out/time.txt; : > $out/heap.txt
echo "start $(date '+%F %T') load $(load)" >> $out/time.txt
# Rounds alternate base and changed so both see the same machine load.
for round in 1 2 3; do
  t "today base r$round"             today-uniform VARIANT=today
  t "today changed r$round"          today-uniform VARIANT=today EXP_DERIVE=1
  t "note-signed base r$round"       note-uniform VARIANT=note NOTE_MODE=signed
  t "note-signed changed r$round"    note-uniform VARIANT=note NOTE_MODE=signed EXP_DERIVE=1
  t "note-setup base r$round"        note-uniform VARIANT=note NOTE_MODE=setup
  t "note-setup changed r$round"     note-uniform VARIANT=note NOTE_MODE=setup EXP_DERIVE=1 EXP_ROWS=14
  t "binding-stock base r$round"     note-uniform VARIANT=binding
  t "binding-stock changed r$round"  note-uniform VARIANT=binding EXP_DERIVE=1 EXP_ROWS=14
  t "binding-device base r$round"    note-uniform VARIANT=binding EXP_PROFILE=1
  t "binding-device derive r$round"  note-uniform VARIANT=binding EXP_PROFILE=1 EXP_DERIVE=1
  t "binding-device changed r$round" note-uniform VARIANT=binding EXP_PROFILE=1 EXP_DERIVE=1 EXP_ROWS=14
done
echo "end $(date '+%F %T') load $(load)" >> $out/time.txt

h "today base"             today-uniform_heap VARIANT=today
h "today changed"          today-uniform_heap VARIANT=today EXP_DERIVE=1
h "note-signed base"       note-uniform_heap VARIANT=note NOTE_MODE=signed
h "note-signed changed"    note-uniform_heap VARIANT=note NOTE_MODE=signed EXP_DERIVE=1
h "note-setup base"        note-uniform_heap VARIANT=note NOTE_MODE=setup
h "note-setup changed"     note-uniform_heap VARIANT=note NOTE_MODE=setup EXP_DERIVE=1 EXP_ROWS=14
h "binding-stock base"     note-uniform_heap VARIANT=binding
h "binding-stock changed"  note-uniform_heap VARIANT=binding EXP_DERIVE=1 EXP_ROWS=14
h "binding-device base"    note-uniform_heap VARIANT=binding EXP_PROFILE=1
h "binding-device derive"  note-uniform_heap VARIANT=binding EXP_PROFILE=1 EXP_DERIVE=1
h "binding-device changed" note-uniform_heap VARIANT=binding EXP_PROFILE=1 EXP_DERIVE=1 EXP_ROWS=14

s stock-base
s stock-changed EXP_DERIVE=1 EXP_ROWS=14
s device-base EXP_PROFILE=1
s device-changed EXP_PROFILE=1 EXP_DERIVE=1 EXP_ROWS=14
