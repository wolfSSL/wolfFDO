# mapsum.py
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

# Sum the retained input sections of a GNU ld map file per component.
# Usage: python3 mapsum.py build/wolffdo_size.map
import os
import re
import sys

# objects appear relative to the directory the linker ran in
out = os.path.basename(os.path.dirname(os.path.abspath(sys.argv[1])))
groups = {
    'wolfFDO': out + '/fdo/',
    'wolfCOSE': out + '/cose/',
    'wolfCrypt': out + '/wolfcrypt/',
    'wolfSSL TLS': out + '/wolfssl/',
    'app': out + '/app/',
    'wolfIP': out + '/wolfip/',
    'startup': out + '/port/',
    'libc/libgcc': '/lib/',
}
cols = ('text', 'rodata', 'data', 'bss')
totals = {g: dict.fromkeys(cols, 0) for g in groups}

sec_re = re.compile(r'^ (\.(text|rodata|data|bss)[.\w$]*)\s*$')
line_re = re.compile(r'^\s*(\.(text|rodata|data|bss)[.\w$]*)?\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)')

pending = None
started = False
for line in open(sys.argv[1]):
    # the map opens with the discarded input sections; only the memory
    # map that follows describes what the image keeps
    if line.startswith('Linker script and memory map'):
        started = True
        continue
    if not started:
        continue
    m = sec_re.match(line)
    if m:
        pending = m.group(2)
        continue
    m = line_re.match(line)
    if not m:
        pending = None
        continue
    kind = m.group(2) or pending
    pending = None
    if kind is None:
        continue
    size = int(m.group(4), 16)
    path = m.group(5)
    for g, key in groups.items():
        if key in path:
            totals[g][kind] += size
            break

print('%-14s %8s %8s %8s %8s %8s' % ('component', 'text', 'rodata', 'data', 'bss', 'flash'))
for g in groups:
    t = totals[g]
    if not any(t.values()):
        continue
    print('%-14s %8d %8d %8d %8d %8d' % (g, t['text'], t['rodata'], t['data'], t['bss'], t['text'] + t['rodata'] + t['data']))
