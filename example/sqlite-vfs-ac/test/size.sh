# size.sh "acSize's options" n t: the declaration for n seats sharing this
# host, by agreementChain's README, "Combining the hosts": a copy of acSize
# for each seat, all at once; again at the least -W any printed; and of both
# passes the least -W, the largest of each -S figure and of -A, the largest
# -R of the second, and -I left to the seats.
o=$1; n=$2; t=$3
D=${TMPDIR:-/tmp}/svacz.$$
mkdir "$D" || exit 1
pass() {
  i=0
  while [ $i -lt "$n" ]; do
    ../../acSize $o $2 "$n" "$t" > "$D/$1.$i" &
    i=$((i + 1))
  done
  wait
  sed -n 's/^declare: //p' "$D/$1".*
}
pass 1 > "$D/one"
w=$(awk '{ if (!m || $2 < m) m = $2 } END { printf "%d", m }' "$D/one")
# the last -W given is the one taken
pass 2 "-W $w" > "$D/two"
[ "$(cat "$D/one" "$D/two" | wc -l)" -eq $((2 * n)) ] || { echo "size.sh: acSize failed" >&2; exit 1; }
cat "$D/one" "$D/two" | awk -v two="$n" '
{ for (i = 1; i < NF; ++i) if ($i ~ /^-/) v[$i] = $(i + 1)
  split(v["-S"], s, "/")
  if (NR == 1 || v["-W"] < W) W = v["-W"]
  if (s[1] > S) S = s[1]
  if (s[2] > r) r = s[2]
  if (v["-A"] > A) A = v["-A"]
  if (NR > two && v["-R"] > R) R = v["-R"] }
END { printf "-W %d -L %s -S %d/%d -D %s -d %s -R %d -A %d -I 0 -s %s %s %s\n", W, v["-L"], S, r, v["-D"], v["-d"], R, A, v["-s"], $(NF - 1), $NF }'
rm -r "$D"
