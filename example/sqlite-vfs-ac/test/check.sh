# check.sh short|long: every test program, four times as many at once as
# there are processors, since a run waits far more than it computes, each
# in a directory of its own.  A run that fails is named, with what it said,
# and its directory kept.
#
# The fake's knobs: P is patience, long where a scene needs every seat in
# every subset but as it says; m the longest proposal, 600 having most
# calls go in parts; s and d delay reports and subsets; l leaves seats out.
if [ "$1" = one ]; then
  shift
  D=$1; shift
  "$@" > "$D.out" 2>&1
  e=$?
  if [ $e = 0 ]
  then rm -r "$D" "$D.out"
  else echo "FAIL $*"; cat "$D.out"
    # 128 and SIGALRM
    [ $e = 142 ] && echo "OUT OF TIME: the run past the time it is given.  A slow host has this as well as a fault"
    echo "kept in $D"; exit 1
  fi
  exit 0
fi
D=${TMPDIR:-/tmp}/svac.$$
mkdir "$D" || exit 1
n=0
run() { n=$((n + 1)); echo "$D/$n $*" | sed "s|DIR|$D/$n|"; }
late=s=0:2000,d=0:1000
if [ "$1" = long ]; then seeds="1 2 3 4 5"; k="1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16"; ks=16; at="0 2 3"; two=$(seq 32); twos=32
else seeds="1"; k="1 11 21"; ks=31; at="0 2"; two="0 13 26 39"; twos=52
fi
{
for r in $seeds; do
  run ./bad $r DIR
  # its holder is to miss no link until it is cut, so patience is not short
  run ./sql wal wal t=1,m=4096,P=2000000,r=$r DIR 0
  run ./sql wal wal t=1,m=4096,P=50000,r=$r DIR 1
  for m in delete truncate persist; do
    # the slowest first
    for i in $k; do
      run ./sql cut $m t=1,m=4096,P=1000,r=$r DIR $i $ks
      run ./sql cut $m t=1,m=600,P=1500,s=0:500,r=$r DIR $((i + 1)) $((ks * 3))
    done
    run ./sql cut $m t=1,m=600,P=5000,l=1,$late,r=$r DIR $r 41 4
    for i in $k; do
      run ./sql kill $m t=1,m=4096,P=2000000,r=$r DIR $i $ks
      run ./sql kill $m t=1,m=600,P=2000000,s=0:500,r=$r DIR $((i + 1)) $((ks * 2))
    done
    run ./sql kill $m t=1,m=600,P=20000,l=1,$late,r=$r DIR $r 41 4
    run ./sql diff $m t=1,m=4096,P=2000000,r=$r DIR $r
    run ./sql diff $m t=1,m=600,P=2000000,s=0:500,r=$r DIR $((r + 100))
  done
  # two databases: from late in the writes, through the super-journal's life
  if [ $r = 1 ]; then
    for m in delete truncate persist; do
      for i in $two; do
        run ./sql cut2 $m t=1,m=4096,P=1000,r=$r DIR $((300 + i)) $twos
        run ./sql kill2 $m t=1,m=4096,P=2000000,r=$r DIR $((420 + i)) $twos
      done
    done
  fi
  for s in $at; do
    for i in 0 1 2 3 4 5 6 7 8 9; do run ./sql hurt delete t=1,m=4096,P=5000,r=$r DIR $s $i; done
  done
  for i in 0 1 2 3; do run ./sql all delete t=1,m=4096,P=2000000,r=$r DIR $i; done
  for i in 1 2; do run ./sql lie delete t=$i,m=4096,P=2000000,r=$r DIR; done
  run ./sql uri delete t=1,m=4096,P=2000000,r=$r DIR
  run ./sql cost delete t=1,m=4096,P=2000000,r=$r DIR
  for i in P=2000000 P=2000000,$late; do
    for s in 1 2 5; do run ./scenes $s t=1,m=4096,$i,r=$r DIR; done
  done
  for i in P=5000 P=5000,s=0:3000,d=0:2000 P=20000,s=0:3000; do
    for s in 3 4 6; do run ./scenes $s t=1,m=4096,$i,r=$r DIR; done
  done
  for i in P=20000,l=10 P=20000,l=25,$late; do run ./scenes 1 t=1,m=4096,$i,r=$r DIR; done
done
} > "$D/list"
n=$(wc -l < "$D/list")
if xargs -P $((4 * $(getconf _NPROCESSORS_ONLN))) -L 1 sh test/check.sh one < "$D/list"
then rm -r "$D"; echo "$((n)) runs, none failed"
else echo "of $((n)) runs, those above failed"; exit 1
fi
