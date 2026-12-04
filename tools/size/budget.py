# budget.py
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

# Extract the footprint figures from a tools/size report, and optionally
# check them against the BUDGET file.
# Usage: make -C tools/size -s report | python3 -I budget.py [--check BUDGET] [--tol BYTES]
import re
import sys

check = None
tol = 0
args = sys.argv[1:]
while args:
    if args[0] == '--check':
        check = args[1]
        args = args[2:]
    elif args[0] == '--tol':
        tol = int(args[1])
        args = args[2:]
    else:
        sys.exit('unknown argument ' + args[0])

profile = None
got = {}
section = None
for line in sys.stdin:
    m = re.match(r'=== profile (\S+),', line)
    if m:
        profile = m.group(1)
    if line.startswith('==='):
        section = line
        continue
    m = re.match(r'(wolfFDO|wolfCOSE|wolfCrypt)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)', line)
    if m and 'retained' in (section or ''):
        got[m.group(1).lower() + '_flash'] = int(m.group(6))
    m = re.match(r'\s*(\d+)\s+(\d+)\s+(\d+)\s+\d+\s+[0-9a-f]+\s+\S+\.elf', line)
    if m:
        got['image_text'] = int(m.group(1))
        got['image_bss'] = int(m.group(3))
    m = re.match(r'sizeof_WOLFFDO_CTX\s+(\d+)', line)
    if m:
        got['ctx'] = int(m.group(1))
    m = re.match(r'\S+:\d+:\d+:(\S+)\t(\d+)\t', line)
    if m and 'stack' in (section or '') and 'stack_max' not in got:
        got['stack_max'] = int(m.group(2))

if profile is None or not got:
    sys.exit('no report on stdin')

for key in sorted(got):
    print('%s %s %d' % (profile, key, got[key]))

if check is not None:
    bad = 0
    budget = {}
    for line in open(check):
        line = line.split('#')[0].split()
        if len(line) == 3 and line[0] == profile:
            budget[line[1]] = int(line[2])
    for key in sorted(got):
        if key in budget and got[key] > budget[key] + tol:
            print('%s %s %d exceeds budget %d (+%d)' % (profile, key, got[key], budget[key], got[key] - budget[key]))
            bad = 1
    sys.exit(bad)
