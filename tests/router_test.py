"""Offline Padavan script tests: fake binary, router commands and process checks."""
import itertools
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

SHELL = sys.argv[1] if len(sys.argv) > 1 else '/bin/sh'
SCRIPT = Path(__file__).resolve().parent.parent / 'padavan' / 'tproxy.sh'
src = SCRIPT.read_text().split('ACTION="$1"')[0]
src = src.replace('RUNTIME_DIR="/tmp/tproxy"', 'RUNTIME_DIR="$PWD"')
src = src.replace('LOCK_DIR="/tmp/tproxy.lock"', 'LOCK_DIR="$PWD/lock"')
src += r'''
TPROXY_BIN="$PWD/dummy"
IPSET=mock_ipset
ip() {
  if [ "$1" = addr ]; then echo " inet 198.51.100.1/24 scope global br0"; else echo "ip $*" >> trace; fi
}
iptables() {
  echo "$*" >> trace
  case " $* " in *" -nL "*) return 1;; esac
  return 0
}
mock_ipset() { echo "ipset $*" >> trace; }
owned() { [ -n "$1" ]; }
kill() { return 0; }
sleep() { command sleep 0.02; }
watchdog() { :; }
preflight() { settings; }
check_proxy() { :; }
wget() { exit 91; }
'''
dummy = r'''#!/bin/sh
case "$2" in
  anytls) [ "$ANYTLS_PASSWORD" = 'private-pass!$ test' ] || exit 89 ;;
  socks5) [ -z "${ANYTLS_PASSWORD+x}" ] || exit 90 ;;
  *) exit 92 ;;
esac
printf '%s\000' "$@" > argv
if [ -e reject ]; then echo 5555555 > dns.ready; else echo "$$" > dns.ready; fi
'''

def run(text, secret="private-pass!$ test", **overrides):
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        exe = base / 'dummy'
        exe.write_text(dummy)
        exe.chmod(0o700)
        (base / 'rules').mkdir()
        (base / 'trace').touch()
        (base / 'test ca.pem').touch()
        body = src + ''.join(f'{k}={shlex.quote(str(v))}\n' for k, v in overrides.items()) + text
        p = subprocess.run([SHELL], input=body, cwd=td, text=True, capture_output=True,
                           env={'PATH': '/bin:/usr/bin', 'LANG': 'C', 'ANYTLS_PASSWORD': secret}, timeout=12)
        assert p.returncode == 0, (p.returncode, p.stdout, p.stderr)
        args = (base / 'argv').read_bytes().decode().split('\0')[:-1] if (base / 'argv').exists() else []
        return args, (base / 'trace').read_text(), p.stdout + p.stderr

def check(fake, udp, clients, auth, protocol):
    username = "secret-user" if auth else ""
    password = "-xyz ' $ * $(echo xyz) ? \"" if auth else ""
    args, trace, output = run(r'''
[ -z "${ANYTLS_PASSWORD+x}" ] || exit 12
settings && launch preview && setup_clients && launch run && setup_network || exit 2
wait
''', ENABLE_FAKEDNS=fake, ENABLE_UDP=udp, PROXY_CLIENTS=clients,
        socks_username=username, socks_password=password, SERVER_TYPE=protocol,
        ANYTLS_SNI="proxy.example.org" if auth else "", ANYTLS_CA="test ca.pem" if auth else "")
    def val(k):
        return args[args.index(k)+1]
    assert 'tcp://192.0.2.120:53' in output
    assert val('-t') == protocol
    assert '--anytls-insecure' not in args
    assert 'private-pass!' not in output + trace and not any('private-pass!' in a for a in args)
    assert val('-s') == '192.0.2.120' and val('-p') == '7890'
    assert val('-d') == 'tcp://192.0.2.120:53' and val('--dns-listen') == '198.51.100.1:5353'
    assert val('-i').endswith('/rules/proxy.ip.list') and val('-m').endswith('/rules/proxy.domain.list')
    assert '--dns-no-aaaa' in args and val('--dns-workers') == '4'
    assert ('--enable-fakedns' in args) == bool(fake)
    assert '--fakedns-port' not in args and '--fakedns-addr' not in args
    assert ('-T' not in args) == bool(udp)
    if protocol == 'anytls' and auth:
        assert val('--anytls-sni') == 'proxy.example.org' and val('--anytls-ca') == 'test ca.pem'
    else:
        assert '--anytls-sni' not in args and '--anytls-ca' not in args
    if auth and protocol == 'socks5':
        assert val('-a') == username and val('-k') == password
        assert username not in output and password not in output
    else:
        assert '-a' not in args and '-k' not in args
        assert 'secret-user' not in output + trace
    assert trace.splitlines()[-1] == '-t nat -A PREROUTING -i br0 -j TPROXY_DNS'
    assert trace.count('-j REDIRECT --to-ports 5353') == 2
    assert ('--match-set tp_client src' in trace) == (clients != 'all')
    assert trace.count('--match-set tp_proxy dst') == 1 + udp
    assert trace.count('--match-set tp_domain dst') == (1 - fake)*(1 + udp)
    assert trace.count('-d 198.18.0.0/15 -j TPROXY') == fake*(1 + udp)
    assert trace.index('--dport 53 -j RETURN') < trace.index('-j TPROXY ')
    assert trace.index('-d 10.0.0.0/8 -j RETURN') < trace.index('-j TPROXY ')

cases = itertools.product((0,1), (0,1), ('all','198.51.100.2 198.51.100.3'), (False,True), ("socks5","anytls"))
for case in cases:
    check(*case)
args, trace, output = run(r'''
settings || exit 3
touch reject
START_TIMEOUT=5
if launch run && setup_network; then exit 4; fi
wait
''')
assert not trace and '--dns-ready-file' in args
args, trace, output = run(r'''
if settings; then exit 5; fi
''', socks_username='secret-user')
assert not args and not trace and 'secret-user' not in output
args, trace, output = run('settings && launch preview\n', DNS_SERVERS='https://site.invalid/token?confidential-test')
assert not args and not trace and 'confidential-test' not in output and 'token' not in output and 'https://[redacted]' in output
run(r'''
PAC_BASE_URL=https://lists.example.org/pac
echo good > "$PROXY_IP_FILE"
echo good > "$PROXY_DOMAIN_FILE"
echo keep > "$RULE_DIR/other"
fetch_rules() { echo bad > "$stage/proxy.ip.list"; echo bad > "$stage/proxy.domain.list"; }
restart_service() { cat "$PROXY_IP_FILE" >> attempts; grep -q good "$PROXY_DOMAIN_FILE"; }
running() { return 1; }
if update_rules 1; then exit 6; fi
grep -q keep "$RULE_DIR/other" && grep -q good "$PROXY_IP_FILE" && grep -q good "$PROXY_DOMAIN_FILE" || exit 7
[ "$(wc -l < attempts | tr -d ' ')" = 2 ] || exit 8
''')
args, trace, output = run('settings && launch preview && launch run || exit 19\nwait\n',
                          SERVER_TYPE='anytls', ANYTLS_INSECURE=1)
assert '--anytls-insecure' in args and '--anytls-insecure' in output and 'private-pass!' not in output
for settings in [dict(SERVER_TYPE='unknown'),dict(SERVER_TYPE='anytls',secret=''),
                 dict(SERVER_TYPE='anytls',ANYTLS_INSECURE=1,ANYTLS_CA='test ca.pem'),
                 dict(SERVER_TYPE='anytls',ANYTLS_INSECURE=2),
                 dict(SERVER_TYPE='anytls',ANYTLS_CA='not-here'),dict(SERVER_PORT='65536')]:
    run('if settings; then exit 20; fi\n', **settings)
for url in ['file:///tmp/a','https://', 'https://user:pw@host', 'http://foo:0/', 'http://foo:65536', 'http://x/path?token=x']:
    run('if update_rules 0; then exit 21; fi\n', PAC_BASE_URL=url)
run(r'''
if update_rules 0; then exit 22; fi
echo good > "$PROXY_IP_FILE"
echo good > "$PROXY_DOMAIN_FILE"
update_rules 0 || exit 23
PAC_BASE_URL="https://lists.example.org:8443/geo/"
wget() {
    case "$6" in
        https://lists.example.org:8443/geo/proxy.ip.list) echo remote-ip > "$5" ;;
        https://lists.example.org:8443/geo/proxy.site.list) echo remote-dom > "$5" ;;
        *) exit 24 ;;
    esac
}
update_rules 0 && grep -q remote-ip "$PROXY_IP_FILE" && grep -q remote-dom "$PROXY_DOMAIN_FILE" || exit 25
''')
print(SHELL, '32 launch permutations plus readiness, credential, URL, local/remote lists and rollback tests passed')
