#!/usr/bin/env python3
# EAP server: the peer's name must be the one it has proved with the
# response to our challenge, not the one it sent as its EAP identity. Our
# own client always sends the same name in both, so use a scripted peer.

import hashlib
import select
import socket
import struct
import time

from pppfns import (
    IP_A, IP_B, PPPD, PppPeer, SCRATCHDIR, require_link_env, test_fail,
)

require_link_env()

LCP, IPCP, EAP = 0xc021, 0x8021, 0xc227
SECRETS = f'alice srv "alice-pw" {IP_B}\nmallory srv "mallory-pw" {IP_B}\n'


def fcs(data):
    f = 0xffff
    for c in data:
        f ^= c
        for _ in range(8):
            f = (f >> 1) ^ 0x8408 if f & 1 else f >> 1
    return struct.pack('<H', f ^ 0xffff)


class Client:
    def __init__(self, sock, identity, name, password):
        self.sock, self.buf = sock, b''
        self.identity, self.name, self.password = identity, name, password

    def send(self, proto, code, ident, body=b''):
        d = struct.pack('>HHBBH', 0xff03, proto, code, ident, 4 + len(body)) + body
        d += fcs(d)
        out = b''.join(bytes([0x7d, c ^ 0x20]) if c < 0x20 or c in (0x7d, 0x7e)
                       else bytes([c]) for c in d)
        self.sock.sendall(b'\x7e' + out + b'\x7e')

    def handle(self, proto, code, ident, data):
        if proto == LCP and code == 1:
            self.send(LCP, 2, ident, data)
        elif proto == LCP and code == 9:
            self.send(LCP, 10, ident, b'\0' * 4)
        elif proto == EAP and code == 1 and data[0] == 1:       # Identity
            self.send(EAP, 2, ident, b'\x01' + self.identity)
        elif proto == EAP and code == 1 and data[0] == 4:       # MD5-Challenge
            challenge = data[2:2 + data[1]]
            digest = hashlib.md5(bytes([ident]) + self.password + challenge).digest()
            self.send(EAP, 2, ident, b'\x04\x10' + digest + self.name)
        elif proto == EAP and code == 3:                        # Success
            self.send(IPCP, 1, 1, b'\x03\x06' + socket.inet_aton(IP_B))
        elif proto == IPCP and code == 1:
            self.send(IPCP, 2, ident, data)

    def run(self, done, timeout=20):
        self.send(LCP, 1, 1)
        deadline = time.time() + timeout
        while time.time() < deadline and not done():
            if not select.select([self.sock], [], [], 0.1)[0]:
                continue
            try:
                got = self.sock.recv(65536)
            except OSError:
                return
            if not got:
                return
            *frames, self.buf = (self.buf + got).split(b'\x7e')
            for f in frames:
                u, it = bytearray(), iter(f)
                for c in it:
                    u.append(next(it, 0) ^ 0x20 if c == 0x7d else c)
                if u[:2] == b'\xff\x03':
                    del u[:2]
                if len(u) >= 8 and u[0] & 0xc0 == 0xc0 or u[:1] == b'\x80':
                    proto, code, ident, n = struct.unpack('>HBBH', u[:6])
                    self.handle(proto, code, ident, bytes(u[6:2 + n]))


def peername(label, identity, name, password):
    """Log in and return what the ip-up script gets as PEERNAME."""
    out = SCRATCHDIR / f'peername-{label}'
    out.touch()     # the script runs as root with umask 077; we have to read it
    ours, theirs = socket.socketpair()
    server = PppPeer(label, PPPD, IP_A, IP_B, noauth=False, chap_secrets=SECRETS,
                     options=['auth', 'require-eap', 'name', 'srv', 'noccp', 'noipv6',
                              'nobsdcomp', 'nodeflate', 'novj', 'nopcomp', 'noaccomp'],
                     scripts={'ip-up': f'#!/bin/sh\necho "$PEERNAME" > {out}\n'})
    server.start(theirs)
    theirs.close()

    def result():
        if 'Authentication failed' in server.log_text():
            return 'refused'
        return out.read_text().strip() if out.exists() else ''
    Client(ours, identity, name, password).run(result)
    r = result()
    ours.close()
    server.stop()
    return r


r = peername('same', b'mallory', b'mallory', b'mallory-pw')
if r != 'mallory':
    test_fail(f'mallory logged in as mallory, but PEERNAME is {r!r}')
r = peername('wrong', b'alice', b'alice', b'mallory-pw')
if r != 'refused':
    test_fail(f'alice with a wrong password was not refused: {r!r}')
r = peername('other', b'alice', b'mallory', b'mallory-pw')
if r not in ('mallory', 'refused'):
    test_fail(f'mallory logged in with the identity alice, and PEERNAME is {r!r}')
