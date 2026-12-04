#!/bin/bash
# Firmware update through FDO on the wolfBoot simulator: go-fdo serves a
# version 2 image of the simulator's test application through fdo.download,
# examples/onboard_wolfboot stages it in the update partition and requests
# the update, and the simulator must then boot version 2. Needs
# examples/onboard_wolfboot built against the same simulator tree
# (make wolfboot WOLFBOOT_DIR=) and the go-fdo `fdo` binary (README.md).
#
#   tools/interop/wolfboot_sim.sh <fdo binary> <wolfBoot simulator tree> \
#       [port] [work dir]
#
# Copyright (C) 2026 wolfSSL Inc.
#
# This file is part of wolfFDO.
#
# wolfFDO is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfFDO is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, see <https://www.gnu.org/licenses/>.

set -u
FDO=${1:?fdo binary}
WB=${2:?wolfBoot simulator tree}
PORT=${3:-9997}
WORK=${4:-$(mktemp -d)}
TOP=$(cd "$(dirname "$0")/../.." && pwd)
FDO=$(cd "$(dirname "$FDO")" && pwd)/$(basename "$FDO")
WB=$(cd "$WB" && pwd)

mkdir -p "$WORK"
(cd "$WB" && ./tools/keytools/sign --ed25519 --sha256 test-app/image.elf \
    wolfboot_signing_private_key.der 2) > "$WORK/sign.log" 2>&1 ||
    { echo "FAIL sign"; cat "$WORK/sign.log"; exit 1; }
cp "$WB/internal_flash.dd" "$WORK/"
"$FDO" -debug server -http 127.0.0.1:$PORT -ext-http 127.0.0.1:$PORT \
    -reuse-cred -db "$WORK/wbsim.db" -download "$WB/test-app/image_v2_signed.bin" \
    > "$WORK/server.log" 2>&1 &
server=$!
trap 'kill $server 2>/dev/null; wait $server 2>/dev/null' EXIT
for _ in $(seq 1 100); do
    ss -tln 2>/dev/null | grep -q ":$PORT " && break
    sleep 0.1
done
kill -0 $server || { echo "server did not start"; cat "$WORK/server.log"; exit 1; }

fail=0
cd "$WORK"
"$TOP/examples/di" 127.0.0.1 $PORT "$WORK/dev" wolffdo-wbsim > di.log 2>&1 &&
    echo "ok   di" || { echo "FAIL di"; tail -5 di.log; fail=1; }
"$TOP/examples/onboard_wolfboot" 127.0.0.1 $PORT "$WORK/dev" > onboard.log 2>&1 &&
    echo "ok   onboard_wolfboot" || { echo "FAIL onboard_wolfboot"; tail -5 onboard.log; fail=1; }
ver=$(timeout 60 "$WB/wolfboot.elf" get_version 2> boot.log | tail -1)
[ "$ver" = 2 ] && echo "ok   update (boots version 2)" ||
    { echo "FAIL update (booted version '$ver')"; tail -5 boot.log; fail=1; }
exit $fail
