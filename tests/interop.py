#!/usr/bin/env python3
"""Local-only TCP/UDP interop test for one real AnyTLS server at a time.

cc -std=gnu11 -DWITH_ANYTLS -Isrc tests/interop_client.c src/anytls.c \
    src/at_wire.c -pthread -lssl -lcrypto -o interop-client
python3 tests/interop.py --client ./interop-client --kind anytls-go --server ./anytls-server
python3 tests/interop.py --client ./interop-client --kind mihomo --server ./mihomo
python3 tests/interop.py --client ./interop-client --kind geekip --server ./build/anytls-server

The Go reference server generates a transient self-signed certificate. Only its
loopback fixture skips verification. Other servers need openssl. geekip's UDP
relay also requires IPv6 dual-stack support to forward IPv4.
"""
import argparse
import contextlib
import os
from pathlib import Path
import secrets
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

IP = '127.0.0.1'


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        while True:
            data = self.request.recv(8192)
            if not data:
                return
            self.server.observed += len(data)
            self.request.sendall(data)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        self.server.observed.append(len(data))
        sock.sendto(data, self.client_address)


def echo(stack, kind, handler, observed):
    srv = stack.enter_context(kind((IP, 0), handler))
    srv.observed = observed
    thread = threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    stack.callback(srv.shutdown)
    return srv


def certs(root):
    cfg = root / 'cert.cnf'
    cfg.write_text('[req]\nprompt=no\ndistinguished_name=subject\nx509_extensions=ext\n'
                   '[subject]\nCN=localhost\n[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n'
                   'basicConstraints=critical,CA:TRUE\nextendedKeyUsage=serverAuth\n')
    cert, key = root / 'server.crt', root / 'server.key'
    result = subprocess.run(['openssl', 'req', '-new', '-x509', '-nodes', '-newkey', 'rsa:2048',
                             '-config', str(cfg), '-days', '1', '-keyout', str(key), '-out', str(cert)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
    if result.returncode:
        raise RuntimeError('openssl req failed: ' + result.stderr.decode(errors='replace')[-512:])
    return str(cert), str(key)


def server_config(kind, binary, root, port, secret):
    address = f'{IP}:{port}'
    env = os.environ.copy()
    if kind == 'anytls-go':
        # https://github.com/anytls/anytls-go/blob/v0.0.13/cmd/server/main.go
        # This password is a one-use local fixture, never a user credential.
        return [binary, '-l', address, '-p', secret], env, 'anytls-go-ephemeral'
    cert, key = certs(root)
    if kind == 'geekip':
        # https://github.com/geekip/anytls
        env['ANYTLS_PASSWORD'] = secret
        return [binary, '-l', address, '-cert', cert, '-key', key], env, cert
    # https://wiki.metacubex.one/config/inbound/listeners/anytls/
    cfg = root / 'config.yaml'
    cfg.write_text(f"""mode: direct
log-level: warning
ipv6: false
listeners:
  - name: interop
    type: anytls
    listen: {IP}
    port: {port}
    users:
      test: "{secret}"
    certificate: ./server.crt
    private-key: ./server.key
""")
    return [binary, '-d', str(root), '-f', str(cfg)], env, cert


def ready(server, port):
    end = time.monotonic() + 8
    while time.monotonic() < end:
        if server.poll() is not None:
            raise RuntimeError(f'server exited before test, status {server.returncode}')
        try:
            with socket.create_connection((IP, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError('timed out waiting for the AnyTLS listener')


def executable(path):
    resolved = shutil.which(path)
    if not resolved:
        raise argparse.ArgumentTypeError(f'missing or non-executable: {path}')
    return str(Path(resolved).resolve())


def run(args):
    with tempfile.TemporaryDirectory(prefix='at-interop-') as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp).resolve()
        tcp = echo(stack, socketserver.ThreadingTCPServer, TCP, 0)
        udp = echo(stack, socketserver.UDPServer, UDP, [])
        with socket.socket() as reserved:
            reserved.bind((IP, 0))
            port = reserved.getsockname()[1]
            secret = secrets.token_hex(24)
            cmd, env, ca = server_config(args.kind, args.server, root, port, secret)
        log = root / 'server.log'
        with log.open('wb') as capture:
            proc = subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    stdout=capture, stderr=subprocess.STDOUT)
        try:
            ready(proc, port)
            result = subprocess.run([args.client, str(port), str(tcp.server_address[1]),
                                     str(udp.server_address[1]), ca], cwd=root,
                                    env=dict(os.environ, AT_INTEROP_PASSWORD=secret),
                                    stdin=subprocess.DEVNULL, timeout=30)
            if result.returncode:
                raise RuntimeError(f'client failed, status {result.returncode}')
            if proc.poll() is not None:
                raise RuntimeError(f'server exited during test, status {proc.returncode}')
            if tcp.observed != 32769 or udp.observed != [7, 1200, 17]:
                raise RuntimeError(f'echo endpoints saw TCP={tcp.observed}, UDP={udp.observed}')
        except Exception:
            detail = log.read_bytes()[-2048:].decode(errors='replace').replace(secret, '[redacted]')
            if detail:
                print(detail, file=sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        print('PASS', args.kind, 'real-server loopback TCP and UDP interoperability')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--kind', choices=('anytls-go', 'mihomo', 'geekip'), required=True)
    parser.add_argument('--client', type=executable, required=True)
    parser.add_argument('--server', type=executable, required=True)
    options = parser.parse_args()
    try:
        run(options)
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        print(f'FAIL {options.kind}: {exc}', file=sys.stderr)
        sys.exit(1)
