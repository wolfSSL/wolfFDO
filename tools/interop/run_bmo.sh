#!/bin/bash
# Onboard examples/onboard built with BMO=1 against the go-fdo owner side
# of fdo.bmo (Brad Goodman's fdo20-merge3 branch, README.md): an image
# offered on the TO2 channel, a refused offer followed by an accepted one,
# an Owner-signed image with a signed BIOS parameter set, an image signed by
# a provisioning (PERM.7) delegate, and a not_after scope the device has no
# trusted clock for. Runs FDO 1.1 unless FDO_PROTVER=200 is set for
# examples built with WOLFFDO_KEX20_DEVICE_RAND_FIRST, the FDO 2.0 random
# order that branch uses.
#
#   tools/interop/run_bmo.sh <fdo binary> [port] [work dir]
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
PORT=${2:-9996}
WORK=${3:-$(mktemp -d)}
TOP=$(cd "$(dirname "$0")/../.." && pwd)
DB="$WORK/bmo.db"
fail=0
server=

mkdir -p "$WORK"
head -c 9001 /dev/urandom > "$WORK/a.iso"
head -c 20011 /dev/urandom > "$WORK/b.efi"
trap '[ -n "$server" ] && kill $server 2>/dev/null' EXIT

start() {
    "$FDO" -debug server -http 127.0.0.1:$PORT -ext-http 127.0.0.1:$PORT \
        -reuse-cred -db "$DB" "$@" > "$WORK/server-$case.log" 2>&1 &
    server=$!
    for _ in $(seq 1 100); do
        ss -tln 2>/dev/null | grep -q ":$PORT " && return 0
        sleep 0.1
    done
    echo "server did not start"; cat "$WORK/server-$case.log"; exit 1
}

stop() {
    kill $server 2>/dev/null; wait $server 2>/dev/null; server=
}

# case name, then the device environment, then -- and the server switches
onboard() {
    case=$1; shift
    envs=()
    while [ "$1" != "--" ]; do envs+=("$1"); shift; done; shift
    mkdir -p "$WORK/$case"
    start "$@"
    cd "$TOP"
    FDO_PROTVER=${FDO_PROTVER:-101} examples/di 127.0.0.1 $PORT "$WORK/$case/dev" \
        "wolffdo-bmo-$case" > "$WORK/$case/di.log" 2>&1 &&
    env WOLFFDO_BMO=1 "${envs[@]}" examples/onboard 127.0.0.1 $PORT \
        "$WORK/$case/dev" "$WORK/$case" > "$WORK/$case/onboard.log" 2>&1
    rc=$?
    stop
}

check() {
    if [ $rc -eq 0 ] && "$@"; then echo "ok   $case"; else echo "FAIL $case"; fail=1; fi
}

# the database and its Owner keys exist before the delegate is made
case=init; start; stop
"$FDO" delegate -db "$DB" create prov provision SECP256R1 ec256 \
    > "$WORK/delegate.log" 2>&1
"$FDO" delegate -db "$DB" print prov > "$WORK/prov.pem" 2>> "$WORK/delegate.log"
"$FDO" delegate -db "$DB" key prov > "$WORK/prov.key" 2>> "$WORK/delegate.log"

onboard channel -- -bmo "application/efi:$WORK/b.efi"
check cmp -s "$WORK/b.efi" "$WORK/channel/bmo/b.efi"

onboard nak WOLFFDO_BMO_TYPES=application/efi -- \
    -bmo "application/x-iso9660-image:$WORK/a.iso" -bmo "application/efi:$WORK/b.efi"
check eval '[ ! -e "$WORK/nak/bmo/a.iso" ] && cmp -s "$WORK/b.efi" "$WORK/nak/bmo/b.efi"'

onboard signed -- -bmo-sign -bmo "application/efi:$WORK/b.efi" \
    -bmo-set secure-boot=enabled
check eval 'cmp -s "$WORK/b.efi" "$WORK/signed/bmo/b.efi" &&
    grep -q "(signed)" "$WORK/signed/onboard.log" &&
    grep -q "parameters applied" "$WORK/signed/onboard.log"'

onboard delegate -- -bmo-delegate-provision "$WORK/prov.pem:$WORK/prov.key" \
    -bmo "application/efi:$WORK/b.efi"
check eval 'cmp -s "$WORK/b.efi" "$WORK/delegate/bmo/b.efi" &&
    grep -q "(signed)" "$WORK/delegate/onboard.log"'

# refused with 17 (validity): the example has no trusted clock
onboard notafter -- -bmo-sign -bmo "application/efi:$WORK/b.efi" \
    -bmo-scope-not-after 2099-01-01T00:00:00Z
# go-fdo ends TO2 when the device reports an error: onboarding must fail
rc=$(( rc == 0 ))
check eval '[ ! -e "$WORK/notafter/bmo/b.efi" ] &&
    grep -q "\"fdo.bmo:error\", h'"'"'a20011" "$WORK/server-notafter.log"'

exit $fail
