#!/usr/bin/env python3
"""Test the C AnyTLS client against a tiny independent v2 TLS peer over socketpair."""
import hashlib
import os
from pathlib import Path
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile


HEADER = struct.Struct("!BIH")
WASTE, SYN, PSH, FIN, SETTINGS, ALERT, PADDING, SYNACK, PING, PONG, SERVER_SETTINGS = range(11)


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def tls_context(root):
    # A short-lived private test CA, then a distinct server leaf with one DNS SAN.
    config = root / "cert.cnf"
    config.write_text("[req]\nprompt=no\ndistinguished_name=dn\n[dn]\nCN=Test Root\n"
                      "[authority]\nbasicConstraints=critical,CA:TRUE\n"
                      "keyUsage=critical,keyCertSign,cRLSign\n"
                      "[leaf]\nbasicConstraints=critical,CA:FALSE\n"
                      "subjectAltName=DNS:proxy.test\nextendedKeyUsage=serverAuth\n")

    def openssl(*args):
        p = subprocess.run(["openssl", *args], capture_output=True, cwd=root, timeout=15)
        check(p.returncode == 0, p.stderr.decode(errors="replace"))

    req = ("req", "-new", "-nodes", "-newkey", "rsa:2048", "-config", "cert.cnf")
    openssl(*req, "-keyout", "ca.key", "-x509", "-days", "1", "-extensions", "authority",
            "-out", "ca.pem")
    openssl(*req, "-keyout", "server.key", "-subj", "/CN=proxy.test", "-out", "server.csr")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", "42", "-days", "1", "-extfile", "cert.cnf", "-extensions", "leaf",
            "-out", "server.crt")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root / "server.crt", root / "server.key")
    return ctx


def read(sock, length):
    buf = bytearray()
    while len(buf) < length:
        data = sock.recv(length - len(buf))
        check(data, f"unexpected TLS EOF after {len(buf)}/{length} bytes")
        buf.extend(data)
    return bytes(buf)


def frame(cmd, sid=0, data=b""):
    return HEADER.pack(cmd, sid, len(data)) + data


def expect(sock, cmd, sid):
    for _ in range(16):
        kind, stream, size = HEADER.unpack(read(sock, HEADER.size))
        payload = read(sock, size)
        if kind == WASTE:
            continue
        check((kind, stream) == (cmd, sid), f"expected {cmd}/{sid}, got {kind}/{stream}")
        return payload
    raise AssertionError("excess padding")


def expect_psh(sock, data):
    got = bytearray()
    while len(got) < len(data):
        chunk = expect(sock, PSH, 1)
        check(chunk, "empty PSH")
        got.extend(chunk)
        check(data.startswith(got), f"wrong PSH content {got!r}")


def split_write(sock, data):
    # Fragment both the header and body across several TLS records.
    for lo, hi in [(0, 1), (1, 5), (5, 8), (8, None)]:
        if data[lo:hi]:
            sock.sendall(data[lo:hi])


def datagrams():
    entries = [(b"\x00" + socket.inet_aton("192.0.2.25"), 53, b"one\0"),
               (b"\x01" + socket.inet_pton(socket.AF_INET6, "2001:db8::1"), 443, b"six"),
               (b"\x02\x07up.test", 80, b"dns")]
    return b"".join(a + struct.pack("!HH", p, len(b)) + b for a, p, b in entries)


def serve(sock, mode, password):
    check(read(sock, 32) == hashlib.sha256(password.encode()).digest(), "authentication digest")
    pad = struct.unpack("!H", read(sock, 2))[0]
    check(pad == 30, f"unexpected default auth padding {pad}")
    read(sock, pad)
    check(b"v=2" in expect(sock, SETTINGS, 0).splitlines(), "client did not request AnyTLS v2")
    split_write(sock, frame(SERVER_SETTINGS, 0, b"v=2"))
    check(not expect(sock, SYN, 1), "nonempty SYN")
    host = b"sp.v2.udp-over-tcp.arpa" if mode == "udp" else b"example.test"
    dest = bytes([3, len(host)]) + host + struct.pack("!H", 0 if mode == "udp" else 443)
    if mode == "udp":
        dest += bytes([0, 1]) + bytes(6)  # unconnected UoT, IPv4 0.0.0.0:0
    expect_psh(sock, dest)
    if mode == "denied":
        split_write(sock, frame(SYNACK, 1, b"connection refused"))
        # test() keeps TLS open while the client handles the refusal.
        return
    split_write(sock, frame(SYNACK, 1))
    if mode == "udp":
        wire = datagrams()
        expect_psh(sock, wire)
        # Split the address and payload across PSH frames, coalesce the trailing packets.
        split_write(sock, frame(PSH, 1, wire[:2]) + frame(PSH, 1, wire[2:10]) +
                    frame(PSH, 1, wire[10:]))
    else:
        expect_psh(sock, b"client\0data")
        split_write(sock, frame(WASTE, 0, b"pad") + frame(PING, 7))
        check(not expect(sock, PONG, 7), "unexpected heartbeat payload")
        split_write(sock, frame(PSH, 1, b"serv") + frame(PSH, 1, b"er\0reply") + frame(FIN, 1))


def test(binary, ctx, ca, mode):
    sni = "wrong.test" if mode == "badcert" else "proxy.test"
    password = secrets.token_hex(20)
    names = []
    ctx.set_servername_callback(lambda sock, name, current: names.append(name))
    server, peer = socket.socketpair()
    with server, peer:
        server.settimeout(6)
        args = [binary, mode, str(peer.fileno()), sni, str(ca)]
        proc = subprocess.Popen(args, pass_fds=(peer.fileno(),),
                                env=dict(os.environ, AT_TEST_PASSWORD=password))
        peer.close()
        try:
            with ctx.wrap_socket(server, server_side=True, do_handshake_on_connect=False) as tls:
                if mode == "badcert":
                    try:
                        tls.do_handshake()
                        check(not tls.recv(1), "client disclosed authentication despite wrong SAN")
                    except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
                        pass
                else:
                    tls.do_handshake()
                    serve(tls, mode, password)
                check(names == [sni], f"unexpected TLS server name {names!r}")
                check(proc.wait(timeout=6) == 0, f"{mode}: at-client exited {proc.returncode}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    print("PASS AnyTLS", mode)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ctx = tls_context(root)
        # Exercise process teardown while TLS workers are closing UDP associations.
        repeats = int(os.environ.get("AT_UDP_REPEATS", "3"))
        for mode in ("tcp", "denied", "badcert") + ("udp",) * max(1, repeats):
            test(sys.argv[1], ctx, root / "ca.pem", mode)


if __name__ == "__main__":
    main()
