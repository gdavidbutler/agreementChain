# real.sh seconds scene ...: the real chain on the loopback, four seats to a
# scene, each scene of those named in a directory of its own, all at once.
# A scene that fails is named, with what it said, and its directory kept.
# The seats' declaration is test/size.sh's for this host, on a LAN's
# figures, all seats sending pages; the records kept are for a seat away
# as long as a scene cuts one.
D=${TMPDIR:-/tmp}/svacr.$$
L=$1; shift
mkdir "$D" || exit 1
lan="-W 1000000000 -P 1 -u 4200"
decl=$(sh test/size.sh "$lan" 4 1 | sed 's/-R [0-9]*/-R 67108864/')
echo "declared: $decl"
three=$(sh test/size.sh "$lan" 3 0)
n=0
for a in "$@"; do
  n=$((n + 1))
  # scene:mode:the rest
  s=${a%%:*}; k=$decl; [ $s = three ] && k=$three; r=${a#*:}; m=${r%%:*}; r=${r#*:}
  (
    timeout "$L" ./sql $s $m "$k" "$D/$n" $(echo "$r" | tr : ' ') > "$D/$n.out" 2>&1
    e=$?
    if [ $e = 0 ]
    then echo "$a, $(cat "$D/$n/rss") at most a seat: $(cat "$D/$n.out")"; rm -r "$D/$n" "$D/$n.out"
    else echo "FAIL $a"; cat "$D/$n.out" "$D/$n"/*.err
      # timeout's own status, and 128 and SIGALRM
      case $e in 124|142) echo "OUT OF TIME: the scene past the time it is given.  A slow host has this as well as a fault";; esac
      echo "kept in $D/$n"
    fi
  ) &
  # the ports are the process's number's
  sleep 0.2
done
wait
if [ -z "$(ls "$D")" ]
then rmdir "$D"; echo "$n scenes, none failed"
else exit 1
fi
