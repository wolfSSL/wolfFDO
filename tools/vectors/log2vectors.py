# log2vectors.py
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

# Rebuild tests/to_vectors.h and tests/di_vectors.h from go-fdo client
# transcripts (`fdo client -debug`): each message body is printed in CBOR
# diagnostic notation, which this encodes back to deterministic CBOR.
#   python3 -I log2vectors.py <captures dir> <output dir>
# The messages are picked by direction, type and occurrence; see TABLES.

import os
import re
import sys

# ----- CBOR diagnostic notation -> bytes


class Parser:
    def __init__(self, text):
        self.t = text
        self.i = 0

    def ws(self):
        while self.i < len(self.t) and self.t[self.i] in ' \t\r\n':
            self.i += 1

    def peek(self):
        self.ws()
        return self.t[self.i] if self.i < len(self.t) else ''

    def take(self, s):
        self.ws()
        if not self.t.startswith(s, self.i):
            raise ValueError('expected %r at %d: %r' % (s, self.i,
                                                       self.t[self.i:self.i + 20]))
        self.i += len(s)

    def value(self):
        c = self.peek()
        if c == '[':
            self.take('[')
            items = []
            while self.peek() != ']':
                items.append(self.value())
                if self.peek() == ',':
                    self.take(',')
            self.take(']')
            return items
        if c == '{':
            self.take('{')
            items = []
            while self.peek() != '}':
                k = self.value()
                self.take(':')
                items.append((k, self.value()))
                if self.peek() == ',':
                    self.take(',')
            self.take('}')
            return Map(items)
        if c == 'h' and self.t.startswith("h'", self.i):
            self.take("h'")
            j = self.t.index("'", self.i)
            b = bytes.fromhex(self.t[self.i:j])
            self.i = j + 1
            return b
        if c == '"':
            self.take('"')
            out = ''
            while self.t[self.i] != '"':
                if self.t[self.i] == '\\':
                    self.i += 1
                out += self.t[self.i]
                self.i += 1
            self.i += 1
            return out
        m = re.match(r'-?\d+', self.t[self.i:])
        if m:
            self.i += m.end()
            n = int(m.group(0))
            if self.peek() == '(':
                self.take('(')
                v = self.value()
                self.take(')')
                return Tag(n, v)
            return n
        for word, val in (('true', True), ('false', False), ('null', None)):
            if self.t.startswith(word, self.i):
                self.i += len(word)
                return val
        raise ValueError('unexpected %r at %d' % (self.t[self.i:self.i + 20],
                                                  self.i))


class Map:
    def __init__(self, items):
        self.items = items


class Tag:
    def __init__(self, n, v):
        self.n = n
        self.v = v


def head(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 0x100:
        return bytes([(major << 5) | 24, n])
    if n < 0x10000:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, 'big')
    if n < 0x100000000:
        return bytes([(major << 5) | 26]) + n.to_bytes(4, 'big')
    return bytes([(major << 5) | 27]) + n.to_bytes(8, 'big')


def encode(v):
    if v is True:
        return b'\xf5'
    if v is False:
        return b'\xf4'
    if v is None:
        return b'\xf6'
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b''.join(encode(x) for x in v)
    if isinstance(v, Map):
        return head(5, len(v.items)) + b''.join(encode(k) + encode(x)
                                                for k, x in v.items)
    if isinstance(v, Tag):
        return head(6, v.n) + encode(v.v)
    raise TypeError(type(v))


# ----- the transcript: (direction, type, value) in order, plaintext
# preferred over the encrypted body of the same message


def messages(path):
    out = []
    lines = open(path).read().split('\n')
    i = 0
    while i < len(lines):
        m = re.match(r'\[[^\]]*\] DEBUG: (\w+(?: \w+)?)', lines[i])
        if not m:
            i += 1
            continue
        kind = m.group(1)
        msgType = None
        body = None
        i += 1
        while i < len(lines) and lines[i].startswith('  '):
            line = lines[i].strip()
            if line.startswith('dump: '):
                pm = re.search(r'POST /fdo/\d+/msg/(\d+) ', line)
                if pm:
                    msgType = int(pm.group(1))
                tm = re.search(r'Message-Type: (\d+)', line)
                if tm:
                    msgType = int(tm.group(1))
            elif line.startswith('msg: '):
                msgType = int(line[5:])
            elif line.startswith('body: '):
                body = Parser(line[6:]).value()
            i += 1
        if msgType is None or body is None:
            continue
        if kind == 'request':
            # the plaintext was logged just before an encrypted request
            if out and out[-1][0] == 'req' and out[-1][1] == msgType \
                    and out[-1][3]:
                continue
            out.append(['req', msgType, body, False])
        elif kind == 'unencrypted request':
            out.append(['req', msgType, body, True])
        elif kind == 'response':
            out.append(['resp', msgType, body, False])
        elif kind == 'decrypted response':
            # replaces the encrypted response logged just before it
            if out and out[-1][0] == 'resp' and out[-1][1] == msgType:
                out[-1] = ['resp', msgType, body, True]
            else:
                out.append(['resp', msgType, body, True])
    return out


def pick(msgs, direction, msgType, nth=1, path=()):
    n = 0
    for d, t, body, _ in msgs:
        if d == direction and t == msgType:
            n += 1
            if n == nth:
                for idx in path:
                    body = body[idx]
                return body if isinstance(body, bytes) else encode(body)
    raise KeyError('%s %d #%d' % (direction, msgType, nth))


# name -> (log, direction, type, occurrence, path into the body)
TABLES = {
    'to_vectors.h': (
        'client200_to.log',
        'TO1 and TO2 message bytes reconstructed from the go-fdo\n'
        ' * 2.0 client transcript (-debug output, deterministic CBOR).',
        [('to1HelloRv30', 'req', 30, 1, ()),
         ('to1HelloRvAck31', 'resp', 31, 1, ()),
         ('to1ProveToRv32', 'req', 32, 1, ()),
         ('to1RvRedirect33', 'resp', 33, 1, ()),
         ('to2Probe80', 'req', 80, 1, ()),
         ('to2HelloAck81', 'resp', 81, 1, ()),
         ('to2ProveDevice82', 'req', 82, 1, ()),
         ('to2ProveOvHdr83', 'resp', 83, 1, ()),
         ('to2OvNextEntry85', 'resp', 85, 1, ()),
         ('to2SetupDevice87', 'resp', 87, 1, ()),
         ('to2OwnerSvcInfo89Dl', 'resp', 89, 3, ())]),
    'di_vectors.h': (
        'client200_di.log',
        'DI.AppStart MfgInfo and DI.SetCredentials OVHeader bytes\n'
        ' * captured from the go-fdo 2.0 server.',
        [('diMfgInfo', 'req', 10, 1, (2,)),
         ('diOvHeader', 'resp', 11, 1, (2,))]),
}

LICENSE = """/* %s
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfFDO.
 *
 * wolfFDO is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfFDO is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 */

/* %s
 * Generated by tools/vectors/log2vectors.py; do not edit. */
"""


def c_array(name, data):
    lines = ['static const uint8_t %s[%d] = {' % (name, len(data))]
    for i in range(0, len(data), 12):
        chunk = ', '.join('0x%02X' % b for b in data[i:i + 12])
        lines.append('    ' + chunk + (',' if i + 12 < len(data) else ''))
    lines.append('};')
    return '\n'.join(lines)


def main():
    captures, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    for fname, (log, title, table) in TABLES.items():
        msgs = messages(os.path.join(captures, log))
        guard = fname.upper().replace('.', '_')
        parts = [LICENSE % (fname, title),
                 '#ifndef %s\n#define %s\n\n#include <stdint.h>\n' % (guard, guard)]
        for name, d, t, nth, path in table:
            parts.append(c_array(name, pick(msgs, d, t, nth, path)) + '\n')
        parts.append('#endif /* %s */\n' % guard)
        with open(os.path.join(outdir, fname), 'w') as f:
            f.write('\n'.join(parts))
        print('wrote', os.path.join(outdir, fname))


if __name__ == '__main__':
    main()
