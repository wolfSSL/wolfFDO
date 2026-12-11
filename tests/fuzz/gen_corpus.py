# gen_corpus.py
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

# Seed corpus for the wolfFDO fuzz harnesses, built from the captured
# go-fdo vectors in the unit tests.
#   python3 -I gen_corpus.py <tests dir> <corpus dir>
import os
import re
import sys

tests = sys.argv[1]
out = sys.argv[2]


def arrays(path):
    src = open(path).read()
    for m in re.finditer(r'(\w+)\[\d+\] = \{(.*?)\};', src, re.S):
        yield m.group(1), bytes(int(x, 16) for x in
                                re.findall(r'0x([0-9A-Fa-f]{2})', m.group(2)))


def put(group, name, data):
    d = os.path.join(out, group)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), 'wb') as f:
        f.write(data)


vec = dict(arrays(os.path.join(tests, 'to_vectors.h')))
vec.update(dict(arrays(os.path.join(tests, 'di_vectors.h'))))
vec.update(dict(arrays(os.path.join(tests, 'delegate_vectors.h'))))


def head(major, n):
    if n < 24:
        return bytes([major | n])
    if n < 0x100:
        return bytes([major | 24, n])
    return bytes([major | 25]) + n.to_bytes(2, 'big')


def bstr(b):
    return head(0x40, len(b)) + b

# decoders: selector byte then CBOR
sel = {'ovheader': 0, 'rvinfo': 1, 'errmsg': 2, 'to1d': 3, 'sign1': 4,
       'cred': 5, 'hash': 6, 'pubkey': 7, 'siginfo': 8, 'probe': 9,
       'delegate': 10, 'sign1u': 11}
put('decode', 'delegate1', bytes([sel['delegate'], 0x81]) +
    bstr(vec['dlgOnbCert0']))
put('decode', 'delegate2', bytes([sel['delegate'], 0x82]) +
    bstr(vec['dlgOnb2Cert0']) + bstr(vec['dlgOnb2Cert1']))
put('decode', 'delegate_rv', bytes([sel['delegate'], 0x81]) +
    bstr(vec['dlgRvCert0']))
put('decode', 'sign1u', bytes([sel['sign1u']]) + vec['to2ProveOvHdr83'])
put('decode', 'ovheader', bytes([sel['ovheader']]) + vec['diOvHeader'])
# the RendezvousInfo item sits after protver and guid in the header
hdr = vec['diOvHeader']
rv_start = 1 + 3 + 17
put('decode', 'rvinfo', bytes([sel['rvinfo']]) + hdr[rv_start:rv_start + 60])
put('decode', 'errmsg', bytes([sel['errmsg']]) +
    bytes.fromhex('8518660518506e6f7420666f756e641a690d8c7df6'))
# to1d from the RVRedirect: [1, 0, [to1d]] -> skip 4 bytes
put('decode', 'to1d', bytes([sel['to1d']]) + vec['to1RvRedirect33'][4:])
put('decode', 'sign1', bytes([sel['sign1']]) + vec['to1ProveToRv32'])
put('decode', 'sign1_ovhdr', bytes([sel['sign1']]) + vec['to2ProveOvHdr83'])
put('decode', 'hash', bytes([sel['hash']]) + bytes.fromhex('822f5820' + '00' * 32))
put('decode', 'pubkey', bytes([sel['pubkey']]) + hdr[hdr.find(b'\x83\x0a\x01'):][:96])
put('decode', 'siginfo', bytes([sel['siginfo']]) + bytes.fromhex('822640'))
put('decode', 'probe', bytes([sel['probe']]) + vec['to2Probe80'])
# a credential image: header "WFDO" ver gen len crc then CBOR body
body = bytes.fromhex('87f518c86777666f6c6666646f50' + '00' * 16 + '81818201' +
                     '4100822f5820' + '00' * 32 + '50' + '11' * 16)
put('decode', 'cred', bytes([sel['cred']]) + b'WFDO' + bytes([1, 0, 0, 0, 1]) +
    len(body).to_bytes(2, 'little') + b'\0\0\0\0' + body)

# http: chunk byte, buffer size byte, then the raw reply
hdr31 = (b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\nAuthorization: Bearer abc\r\n'
         b'Content-Type: application/cbor\r\nMessage-Type: 31\r\n\r\n'
         % len(vec['to1HelloRvAck31'])) + vec['to1HelloRvAck31']
put('http', 'ack31', bytes([255, 64]) + hdr31)
put('http', 'ack31_small', bytes([3, 2]) + hdr31)
err = bytes.fromhex('8518660518506e6f7420666f756e641a690d8c7df6')
put('http', 'error500', bytes([16, 16]) +
    (b'HTTP/1.1 500 Internal Server Error\r\nContent-Length: %d\r\n'
     b'Message-Type: 255\r\n\r\n' % len(err)) + err)
put('http', 'nolength', bytes([7, 9]) + b'HTTP/1.1 200 OK\r\nMessage-Type: 33\r\n\r\n\x80')

# svcinfo: the ServiceInfo array of the captured OwnerSvcInfo20 plus a data chunk
o89 = vec['to2OwnerSvcInfo89Dl']
put('svcinfo', 'download_setup', b'\x00' + o89[3:])
data_kv = (bytes.fromhex('81' '82' '71') + b'fdo.download:data' +
           bytes.fromhex('582a5828') +
           bytes.fromhex('86408050000102030405060708090a0b0c0d0e0f00812f50a0a1a2a3a4a5a6a7a8a9aaabacadaeaf'))
put('svcinfo', 'download_data', b'\x00' + data_kv)
put('svcinfo', 'other_active', b'\x00' + bytes.fromhex('81826e') + b'fdo.wget:activ' + bytes.fromhex('41f5'))
cmd_kv = (bytes.fromhex('83') +
          bytes.fromhex('82') + b'\x72fdo.command:active' + bytes.fromhex('41f5') +
          bytes.fromhex('82') + b'\x73fdo.command:command' + bytes.fromhex('4564') + b'echo' +
          bytes.fromhex('82') + b'\x70fdo.command:args' + bytes.fromhex('4a4981') + b'\x65hello')
put('svcinfo', 'command', b'\x01' + cmd_kv)


# fdo.bmo (selector bit 2; 4: delegate peer, 8: with PERM.7, 16: strict)
def tstr(t):
    return head(0x60, len(t)) + t


def kv(key, val):
    return bytes([0x82]) + tstr(key) + bstr(val)


efi = tstr(b'application/efi')
begin = bytes.fromhex('a3' '0005' '03f5' '20') + efi
bmo = (bytes([0x84]) + kv(b'fdo.bmo:active', b'\xf5') +
       kv(b'fdo.bmo:image-begin', begin) +
       kv(b'fdo.bmo:image-data-0', bytes([0x45]) + b'hello') +
       kv(b'fdo.bmo:image-end', b'\xa0'))
put('svcinfo', 'bmo_channel', b'\x02' + bmo)
prot = (bytes.fromhex('a2' '0126' '03') +
        tstr(b'application/cbor+fdo.bmo.image-begin'))
signed = (bytes.fromhex('d284') + bstr(prot) + bytes.fromhex('a1182181') +
          bstr(vec['dlgProvCert0']) + bstr(begin) + bstr(bytes(64)))
put('svcinfo', 'bmo_signed', b'\x0e' + bytes([0x81]) +
    kv(b'fdo.bmo:image-begin', signed))
params = bytes.fromhex('8182') + tstr(b'secure-boot') + b'\xf5'
put('svcinfo', 'bmo_set', b'\x02' + bytes([0x81]) + kv(b'fdo.bmo:set', params))

# bmo: flags (1: set, 2: strict, 4: clock, 8: data and end), scope label
# (1: fdo.scope, 2: fdo.bmo.scope), scope length, scope, payload; the
# harness signs it with the session's Owner key
guid = bytes.fromhex('a1') + tstr(b'guid') + bstr(bytes([0x11]) * 16)
after = bytes.fromhex('a1') + tstr(b'not_after') + bytes.fromhex('1a7fffffff')
gen = bytes.fromhex('a1') + tstr(b'generation') + b'\x01'
put('bmo', 'begin', bytes([8, 0, 0]) + begin)
put('bmo', 'begin_guid', bytes([10, 2, len(guid)]) + guid + begin)
put('bmo', 'begin_after', bytes([12, 1, len(after)]) + after + begin)
put('bmo', 'begin_generation', bytes([0, 2, len(gen)]) + gen + begin)
put('bmo', 'begin_both', bytes([0, 3, len(guid)]) + guid + begin)
put('bmo', 'set', bytes([1, 0, 0]) + params)

# to2: reply index, flags (1: encrypt with the session key, 2: resale),
# then the body that replaces that reply; the indexes follow the mock's
# exchange: 0 DI.SetCredentials, 1 DI.Done, 2 TO1.HelloRVAck,
# 3 TO1.RVRedirect, 4 TO2.HelloDeviceAck, 5 TO2.ProveOVHdr,
# 6 TO2.SetupDevice (encrypted), 7 TO2.OwnerServiceInfo (encrypted), ...
put('to2', 'setcred', bytes([0, 0]) + vec['diOvHeader'])
put('to2', 'rvack', bytes([2, 0]) + vec['to1HelloRvAck31'])
put('to2', 'redirect', bytes([3, 0]) + vec['to1RvRedirect33'])
put('to2', 'helloack', bytes([4, 0]) + vec['to2HelloAck81'])
put('to2', 'proveovhdr', bytes([5, 0]) + vec['to2ProveOvHdr83'])
put('to2', 'setupdevice', bytes([6, 1]) + vec['to2SetupDevice87'])
put('to2', 'ownersvcinfo', bytes([7, 1]) + vec['to2OwnerSvcInfo89Dl'])
put('to2', 'ownersvcinfo_plain', bytes([7, 0]) + vec['to2OwnerSvcInfo89Dl'])
put('to2', 'done', bytes([8, 1]) + bytes.fromhex('8150') + b'\0' * 16)
put('to2', 'error', bytes([5, 0]) + bytes.fromhex('8518660518506e6f7420666f756e641a690d8c7df6'))
# wget: chunk byte, flags (1: SHA-384, 2: URL up to the first newline,
# 4: failed receives), then the server's reply
wbody = bytes(range(256)) * 3
put('wget', 'length', bytes([255, 0]) +
    b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(wbody) + wbody)
put('wget', 'length_sha', bytes([31, 1]) +
    b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(wbody) + wbody)
put('wget', 'close', bytes([6, 4]) + b'HTTP/1.0 200 OK\r\nServer: x\r\n\r\n' + wbody)
put('wget', 'chunked', bytes([2, 0]) +
    b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
    b'10;ext=1\r\n' + wbody[:16] + b'\r\n1\r\n' + wbody[16:17] +
    b'\r\n0\r\nX-T: 1\r\n\r\n')
put('wget', 'notfound', bytes([255, 0]) + b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n')
put('wget', 'url_v6', bytes([255, 2]) + b'https://[::1]:8443/a/b?c=d#e\n' +
    b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc')
print('corpus written to', out)
