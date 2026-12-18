"""Local DNS forwarding and policy tests. No real firewall or upstream."""
import contextlib
import http.server
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading

IP = '127.0.0.1'
seen = []


def read(s, n):
    data = bytearray()
    while len(data) < n:
        chunk = s.recv(n-len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


def response(q, kind):
    seen.append(kind)
    if kind == 'udp':
        return q[:2]+b'\x83\x80'+q[4:]
    return (q[:2]+b'\x81\x80\x00\x01\x00\x01'+q[8:] +
            bytes.fromhex('c00c000100010000004d0004c0000220'))


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(response(data, 'udp'), self.client_address)


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        data = read(s, int.from_bytes(read(s, 2), 'big'))
        payload = response(data, 'tcp')
        s.sendall(struct.pack('!H', len(payload))+payload)


class HTTPS(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == '/dns-query'
        payload = response(self.rfile.read(int(self.headers['Content-Length'])), 'https')
        self.send_response(200)
        self.send_header('Content-Type', 'application/dns-message')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def query(port, name='p', tcp=False, kind=1):
    msg = bytes.fromhex('abab01000001000000000000') + b'\1'+name.encode()+b'\4test\0' + struct.pack('!HH',kind,1)
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.connect((IP, port))
        if tcp:
            s.sendall(struct.pack('!H',len(msg))+msg)
            return read(s,int.from_bytes(read(s,2),'big'))
        s.sendall(msg)
        return s.recv(2048)


@contextlib.contextmanager
def engine(servers, fake=False, deny=False):
    with socket.socket() as s:
        s.bind((IP,0))
        port = s.getsockname()[1]
    env = os.environ.copy()
    if deny:
        env['TEST_DENY_SET'] = '1'
    cmd = [sys.argv[1], f'{IP}:{port}', servers, str(rules), str(int(fake))]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as proc:
        try:
            assert proc.stdout.readline() == b'READY\n'
            yield port, proc
        finally:
            proc.stdin.close()
            assert proc.wait(timeout=10) == 0


def serve(group, server):
    group.enter_context(server)
    threading.Thread(target=server.serve_forever, args=(.05,), daemon=True).start()
    group.callback(server.shutdown)
    return server.server_address[1]


with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
    rules = Path(tmp)/'proxy.domain'
    rules.write_text('p.test\n')
    up = serve(stack,socketserver.TCPServer((IP,0),TCP))
    serve(stack,socketserver.UDPServer((IP,up),UDP))
    servers = f'{IP}:{up}'
    ip = socket.inet_aton('192.0.2.32')
    with engine(servers,True) as (port,proc):
        for stream in (True,False):
            assert query(port,tcp=stream)[-4:] == socket.inet_aton('198.18.0.42')
        assert not seen
        assert query(port,'d')[-4:] == ip
        assert seen == ['udp','tcp']
    with engine('tcp://'+servers) as (port,proc):
        for stream in (True,False):
            assert query(port,tcp=stream)[-4:] == ip
            assert proc.stdout.readline() == b'SET\n'
        for qtype in [28,64,65,255]:
            assert query(port,kind=qtype)[6:8] == b'\0\0'
    with engine(servers,deny=True) as (port,proc):
        assert query(port)[3] & 15 == 2
    if '--doh' in sys.argv:
        key, cert = Path(tmp)/'key', Path(tmp)/'ca.pem'
        subprocess.run(['openssl','req','-x509','-nodes','-newkey','rsa:2048',
                        '-keyout',key,'-out',cert,'-days','1','-subj','/CN=localhost',
                        '-addext','subjectAltName=DNS:localhost'],capture_output=True,check=True)
        os.environ['ND_DOH_CA_FILE'] = str(cert)
        srv = http.server.HTTPServer((IP,0),HTTPS)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert,key)
        srv.socket = tls.wrap_socket(srv.socket,server_side=True)
        https = serve(stack,srv)
        seen.clear()
        with engine(f'https://localhost:{https}/dns-query#{IP}') as (port,proc):
            assert query(port,'d')[-4:] == ip and seen == ['https']
        with engine(f'https://wrong.invalid:{https}/dns-query#{IP}') as (port,proc):
            assert query(port,'d')[3] & 15 == 2
print('PASS local DNS workers, policy, transports and TLS checks where enabled')
