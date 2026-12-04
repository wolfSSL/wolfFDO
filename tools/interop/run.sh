#!/bin/bash
# Onboard the wolfFDO examples against the go-fdo reference server: DI
# and two onboardings in FDO 2.0 (the first also uploading a file), DI and
# one onboarding in FDO 1.1, an RSA Owner, the ES384 profile, and the
# ML-KEM-768 and hybrid key exchanges; every onboarding also fetches a file
# through fdo.wget from a local HTTP server (python3) and runs date through
# fdo.command. Needs the examples built in the tree and the patched go-fdo
# `fdo` binary (README.md).
#
#   tools/interop/run.sh <fdo binary> [port] [work dir]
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
PORT=${2:-9998}
WORK=${3:-$(mktemp -d)}
TOP=$(cd "$(dirname "$0")/../.." && pwd)
fail=0

WPORT=$((PORT + 1))
mkdir -p "$WORK/dl" "$WORK/up" "$WORK/src" "$WORK/www"
head -c 6243 /dev/urandom > "$WORK/fw.bin"
head -c 3001 /dev/urandom > "$WORK/src/log.bin"
head -c 70001 /dev/urandom > "$WORK/www/w.bin"
python3 -m http.server $WPORT --bind 127.0.0.1 --directory "$WORK/www" \
    > "$WORK/www.log" 2>&1 &
www=$!
"$FDO" -debug server -http 127.0.0.1:$PORT -ext-http 127.0.0.1:$PORT \
    -reuse-cred -db "$WORK/interop.db" -download "$WORK/fw.bin" \
    -upload log.bin -upload-dir "$WORK/up" \
    -wget "http://127.0.0.1:$WPORT/w.bin" -command-date \
    > "$WORK/server.log" 2>&1 &
server=$!
trap 'kill $server $www 2>/dev/null; wait $server $www 2>/dev/null' EXIT
for p in $PORT $WPORT; do
    for _ in $(seq 1 100); do
        ss -tln 2>/dev/null | grep -q ":$p " && break
        sleep 0.1
    done
done
kill -0 $server || { echo "server did not start"; cat "$WORK/server.log"; exit 1; }
kill -0 $www || { echo "http server did not start"; cat "$WORK/www.log"; exit 1; }

run() {
    name=$1; shift
    if "$@" > "$WORK/$name.log" 2>&1; then
        echo "ok   $name"
    else
        echo "FAIL $name"; tail -5 "$WORK/$name.log"; fail=1
    fi
}
cd "$TOP"
run di20     examples/di 127.0.0.1 $PORT "$WORK/dev20" wolffdo-ci-20
run onb20    examples/onboard 127.0.0.1 $PORT "$WORK/dev20" "$WORK/dl" "$WORK/src"
run onb20b   examples/onboard 127.0.0.1 $PORT "$WORK/dev20" "$WORK/dl"
cmp -s "$WORK/fw.bin" "$WORK/dl/fw.bin" && echo "ok   download" || { echo "FAIL download"; fail=1; }
cmp -s "$WORK/src/log.bin" "$WORK/up/log.bin" && echo "ok   upload" || { echo "FAIL upload"; fail=1; }
cmp -s "$WORK/www/w.bin" "$WORK/dl/w.bin" && echo "ok   wget" || { echo "FAIL wget"; fail=1; }
# go-fdo -command-date: the device runs date through the allow-list and
# reports its output and a zero exit code
grep -q '"fdo.command:stdout", h' "$WORK/server.log" && \
    grep -q "\"fdo.command:exitcode\", h'00'" "$WORK/server.log" \
    && echo "ok   command" || { echo "FAIL command"; fail=1; }
FDO_PROTVER=101 run di11 examples/di 127.0.0.1 $PORT "$WORK/dev11" wolffdo-ci-11
run onb11    examples/onboard 127.0.0.1 $PORT "$WORK/dev11" "$WORK/dl"
run dirsa    examples/di 127.0.0.1 $PORT "$WORK/devrsa" wolffdo-ci-rsa 5
run onbrsa   examples/onboard 127.0.0.1 $PORT "$WORK/devrsa" "$WORK/dl"
FDO_ES384=1 run di384 examples/di 127.0.0.1 $PORT "$WORK/dev384" wolffdo-ci-384
FDO_ES384=1 run onb384 examples/onboard 127.0.0.1 $PORT "$WORK/dev384" "$WORK/dl"
FDO_KEX=mlkem768 run onbkem examples/onboard 127.0.0.1 $PORT "$WORK/dev20" "$WORK/dl"
FDO_KEX=ecdh256mlkem768 run onbhyb examples/onboard 127.0.0.1 $PORT "$WORK/dev20" "$WORK/dl"
grep -q "kex suite 768" "$WORK/onbkem.log" && grep -q "kex suite 1024" "$WORK/onbhyb.log" \
    && echo "ok   suites" || { echo "FAIL suites"; fail=1; }
exit $fail
