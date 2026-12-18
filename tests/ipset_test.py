"""Unprivileged smoke tests with a private mock executable. No real ipsets."""
from pathlib import Path
import os
import subprocess
import tempfile

src = Path(__file__).resolve().parents[1] / "src"
with tempfile.TemporaryDirectory() as td:
    root = Path(td).resolve()
    mock = root / "mock-ipset"
    mock.write_text("""#!/bin/sh
echo "$*" >> commands
case "$*" in
    *restore) cat > batch; [ "${FAIL:-}" != restore ] ;;
    swap*) [ "${FAIL:-}" != swap ] ;;
    *) exit 0 ;;
esac
""")
    mock.chmod(0o700)
    (root / "main.c").write_text("""
#include <arpa/inet.h>
#include "nd_ipset.h"
int main(int argc, char **argv) {
    if (nd_ipset_setup(argc > 1 ? argv[1] : 0, 1)) return 1;
    if (nd_ipset_add(inet_addr("192.0.2.3"), 0)) return 2;
    if (nd_ipset_add(inet_addr("192.0.2.4"), 1234)) return 3;
    return 0;
}
""")
    exe = root / 'validate'
    subprocess.run([os.getenv("CC", "cc"), "-std=c99", "-Wall", "-Wextra", "-Werror",
                    "-DND_IPSET_USE_CLI", f'-DND_IPSET_PATH="{mock}"', "-I", src,
                    src / "nd_ipset.c", "main.c", "-o", exe], cwd=td, check=True)
    commands = root / 'commands'

    def run(ips=None, fail='', rc=0):
        commands.write_text('')
        args = [exe]
        if ips is not None:
            (root / "ips").write_text(ips)
            args.append("ips")
        p = subprocess.run(args, cwd=td, env={**os.environ, 'FAIL': fail}, capture_output=True)
        assert p.returncode == rc, p.stderr.decode()
        return commands.read_text().splitlines()

    expected = ['-exist create tp_domain hash:ip family inet hashsize 1024 maxelem 32768 timeout 600',
                '-exist add tp_domain 192.0.2.3 timeout 30',
                '-exist add tp_domain 192.0.2.4 timeout 1234']
    assert run() == expected
    valid = '# comment\n\n 192.0.2.4/24 \t# office\r\n203.0.113.1'
    log = run(valid)
    stage = log[1].split()[1]
    assert log[0] == expected[0] and log[2] == '-exist restore'
    assert (root / 'batch').read_text().splitlines() == [
        f'add {stage} 192.0.2.0/24', f'add {stage} 203.0.113.1/32']
    assert log[3].startswith('-exist create tp_proxy hash:net ')
    assert log[4:] == [f'swap {stage} tp_proxy', f'destroy {stage}', *expected[1:]]
    for bad in ['', ' # nothing\n', '1.2.3.4/0', '192.0.2.5/33', '1.2.3.4//24',
                '256.0.0.1', '192.0.2.1\0', '1.2.3.4\nflush tp_proxy',
                '203.0.113.1 timeout 0', '1.2.3.4;id', '1' * 1000]:
        assert not run(bad, rc=1)
    for fail in ['restore', 'swap']:
        log = run(valid, fail=fail, rc=1)
        assert log[-1].startswith('destroy nd_proxy_')
        assert not any('flush' in x or x == 'destroy tp_proxy' for x in log)
        if fail == 'restore':
            assert not any('swap' in x for x in log)
print('ipset CLI mock tests passed')
