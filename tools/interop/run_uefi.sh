#!/bin/bash
# Boot examples/uefi in QEMU with OVMF against the go-fdo owner side of
# fdo.bmo (the commit run_bmo.sh names, README.md): DI and onboarding with
# an image chainloaded from memory, a second boot that reuses the key and
# credential from the UEFI variable store, a refused offer followed by an
# accepted one, an Owner-signed image, an image above the size cap, and a
# server that accepts the connection and never answers. FDO 1.1. Needs
# qemu-system-x86_64, OVMF and gnu-efi (examples/uefi/README.md).
#
#   tools/interop/run_uefi.sh <fdo binary> [port] [work dir]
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
PORT=${2:-9997}
WORK=${3:-$(mktemp -d)}
TOP=$(cd "$(dirname "$0")/../.." && pwd)
OVMF_CODE=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
EX="$TOP/examples/uefi"
fail=0
server=
quiet=

mkdir -p "$WORK" || exit 1
# a fresh directory per run: a variable store left by an earlier run would
# skip the first DI
RUN=$(mktemp -d "$WORK/run-XXXXXX") || exit 1
WORK=$(cd "$RUN" && pwd) || exit 1
[ -n "$WORK" ] && [ -d "$WORK" ] || exit 1
echo "logs in $WORK"
trap '[ -n "$server" ] && kill $server 2>/dev/null; [ -n "$quiet" ] && kill $quiet 2>/dev/null' EXIT

# the agent powers QEMU off when it is done; a 4 KiB cap for the size case
make -s -C "$EX" POWEROFF=1 OUT="$WORK/build_test" \
    EXTRA_CFLAGS="-DWOLFFDO_SERVER_PORT=$PORT" > "$WORK/build.log" 2>&1 &&
make -s -C "$EX" POWEROFF=1 OUT="$WORK/build_cap" \
    EXTRA_CFLAGS="-DWOLFFDO_SERVER_PORT=$PORT -DWOLFFDO_EFI_IMAGE_MAX=4096" \
    >> "$WORK/build.log" 2>&1 &&
make -s -C "$EX" OUT="$WORK/build_err" \
    EXTRA_CFLAGS="-DHELLO_STATUS=EFI_LOAD_ERROR" "$WORK/build_err/hello.efi" \
    >> "$WORK/build.log" 2>&1 || { echo "build failed"; tail "$WORK/build.log"; exit 1; }
cp "$WORK/build_test/hello.efi" "$WORK/hello.efi"
cp "$WORK/build_err/hello.efi" "$WORK/hello-err.efi"
[ "$(stat -c %s "$WORK/hello.efi")" -gt 4096 ] ||
    { echo "hello.efi is not above the 4 KiB cap"; exit 1; }
DB="$WORK/uefi.db"
head -c 9001 /dev/urandom > "$WORK/a.iso"

start() {
    if ss -Htln "sport = :$PORT" 2>/dev/null | grep -q .; then
        echo "port $PORT is already in use"; exit 1
    fi
    "$FDO" -debug server -http 127.0.0.1:$PORT -ext-http 10.0.2.2:$PORT \
        -reuse-cred -db "$DB" "$@" > "$WORK/server-$case.log" 2>&1 &
    server=$!
    for _ in $(seq 1 100); do
        # the listener has to be this server's, not another process's
        ss -Htlnp "sport = :$PORT" 2>/dev/null | grep -q "pid=$server," &&
            return 0
        kill -0 $server 2>/dev/null || break
        sleep 0.1
    done
    echo "server did not start"; cat "$WORK/server-$case.log"; exit 1
}

stop() {
    kill $server 2>/dev/null; wait $server 2>/dev/null; server=
}

# boot <build dir> <vars file>: one QEMU run of the agent, console in
# $WORK/$case.log with the terminal escapes removed
boot() {
    local esp="$WORK/esp-$case"
    mkdir -p "$esp/EFI/BOOT"
    cp "$WORK/$1/wolffdo.efi" "$esp/EFI/BOOT/BOOTX64.EFI"
    [ -f "$2" ] || install -m 0600 "$OVMF_VARS" "$2"
    timeout 180 qemu-system-x86_64 -machine q35 -m 512 -nographic -no-reboot \
        -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
        -drive if=pflash,format=raw,file="$2" \
        -drive format=raw,file=fat:rw:"$esp" \
        -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
        -object rng-random,id=rng0,filename=/dev/urandom \
        -device virtio-rng-pci,rng=rng0 2>&1 | \
        sed 's/\x1b\[[0-9;=]*[A-Za-z]//g' | tr -d '\r' > "$WORK/$case.log"
    rc=${PIPESTATUS[0]}
}

has() {
    grep -aq -- "$1" "$WORK/$case.log"
}

# $1 appears in the console log before $2
before() {
    awk -v a="$1" -v b="$2" 'index($0, a) && !x { x = NR }
        index($0, b) && !y { y = NR }
        END { exit !(x && y && x < y) }' "$WORK/$case.log"
}

srv_has() {
    grep -aq -- "$1" "$WORK/server-$case.log"
}

check() {
    if [ $rc -eq 0 ] && "$@"; then echo "ok   $case"; else echo "FAIL $case"; fail=1; fi
}

case=onboard; start -bmo "application/efi:$WORK/hello.efi"
boot build_test "$WORK/vars.fd"; stop
check eval 'has "DI OK" && has "onboarding OK" &&
    before "onboarding OK" "hello from the image fdo.bmo delivered" &&
    has "FDO agent done"'

case=reboot; start -bmo "application/efi:$WORK/hello.efi"
boot build_test "$WORK/vars.fd"; stop
check eval 'has "loaded from UEFI variable" && ! has "DI OK" &&
    has "credential reuse" && has "hello from the image fdo.bmo delivered"'

case=nak; start -bmo "application/x-iso9660-image:$WORK/a.iso" \
    -bmo "application/efi:$WORK/hello.efi"
boot build_test "$WORK/vars.fd"; stop
check eval 'has "offer: application/x-iso9660-image" &&
    srv_has "reason_code: 1" &&
    has "fdo.bmo image ready: hello.efi" &&
    has "hello from the image fdo.bmo delivered"'

case=signed; start -bmo-sign -bmo "application/efi:$WORK/hello.efi"
boot build_test "$WORK/vars.fd"; stop
check eval 'has "(signed)" && has "hello from the image fdo.bmo delivered"'

# an image that runs and returns an error: the agent reports it as a failure
case=exiterr; start -bmo "application/efi:$WORK/hello-err.efi"
boot build_test "$WORK/vars.fd"; stop
check eval 'has "fdo.bmo image ready: hello-err.efi" &&
    has "hello from the image fdo.bmo delivered" &&
    has "image returned Load Error" && has "=== FDO agent FAILED ==="'

# above the 4 KiB cap: refused before any data, nothing started
case=toolarge; start -bmo "application/efi:$WORK/hello.efi"
boot build_cap "$WORK/vars-cap.fd"; stop
check eval 'has "offer: application/efi" && ! has "image ready" &&
    ! has "hello from the image" && srv_has "reason_code: 3" &&
    has "onboarding OK" && has "=== FDO agent done ===" &&
    ! srv_has "proceeding to send chunks"'

# a server that accepts and never answers: DI fails on the receive timeout,
# the request is cancelled and the agent still finishes
case=silent
python3 -c '
import socket, sys, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(4)
conns = []
while True:
    c, _ = s.accept(); conns.append(c)
' $PORT > "$WORK/silent.server.log" 2>&1 &
quiet=$!
sleep 0.5
boot build_test "$WORK/vars-silent.fd"
kill $quiet 2>/dev/null; wait $quiet 2>/dev/null; quiet=
check eval 'has "DI FAILED" && has "net: last op 5 status Time out" &&
    has "=== FDO agent FAILED ==="'

exit $fail
