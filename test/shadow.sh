#!/bin/sh
#
# agreementChain - one harness run under Shadow
# Copyright (C) 2026 G. David Butler <gdb@dbSystems.com>
#
# This file is part of agreementChain
#
# agreementChain is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# agreementChain is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# test/shadow.sh SHADOW SEED ACTEST arguments...
#
# The harness (ACTEST, an absolute path) with its arguments as one host
# under Shadow (https://shadow.github.io/), Linux's network simulator: a
# simulated host whose processor is infinitely fast, its clock the
# simulation's, so which datagram lands first is the declared physics'
# alone, and one seed runs the same bytes every time.  The run is in a
# directory of its own under TMPDIR, removed when it passes; the
# harness's output is printed either way, and the exit is the
# harness's: Shadow fails a run whose process does not exit 0.

if [ $# -lt 4 ]; then
  echo "usage: test/shadow.sh shadow seed /path/to/acTest arguments..." 1>&2
  exit 2
fi
S=$1
SEED=$2
A=$3
shift 3
if ! command -v "$S" > /dev/null 2>&1; then
  echo "shadow.sh: no Shadow at '$S': it runs on Linux; name it with SHADOW=" 1>&2
  exit 2
fi
case "$A" in
/*) ;;
*) echo "shadow.sh: the harness must be an absolute path: $A" 1>&2; exit 2;;
esac
D=`mktemp -d "${TMPDIR:-/tmp}/acShadow.XXXXXX"` || exit 2
cat > "$D/sim.yaml" <<EOF
general:
  stop_time: 3h
  seed: $SEED
  model_unblocked_syscall_latency: true
network:
  graph:
    type: 1_gbit_switch
hosts:
  h:
    network_node_id: 0
    processes:
    - path: $A
      args: $*
      start_time: 1s
      expected_final_state: {exited: 0}
EOF
(cd "$D" && "$S" sim.yaml > shadow.log 2>&1)
rc=$?
cat "$D"/shadow.data/hosts/h/*.stdout 2>/dev/null
cat "$D"/shadow.data/hosts/h/*.stderr 2>/dev/null 1>&2
if [ $rc -ne 0 ]; then
  echo "shadow.sh: Shadow exited $rc: the run is in $D (shadow.log, shadow.data)" 1>&2
  exit 1
fi
rm -rf "$D"
exit 0
