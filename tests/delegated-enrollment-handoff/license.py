"""Read Install ID or validate/install a supplied license; never print its value."""
import argparse
import json
from pathlib import Path
import subprocess


def installation_code(key):
    return '\n'.join([
        'from authentik.enterprise.api import LicenseSerializer',
        'from authentik.enterprise.models import License',
        'from authentik.enterprise.license import LicenseKey',
        'key=' + repr(key),
        'if not License.objects.filter(key=key).exists():',
        '    serializer=LicenseSerializer(data={"key":key})',
        '    serializer.is_valid(raise_exception=True)',
        '    serializer.save()',
        'print("RESULT:"+str(LicenseKey.cached_summary().status))',
        '',
    ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--file', type=Path, help='Private license file; omit to read Install ID')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    config = json.loads((root / '.state/config.json').read_text())
    preflight = subprocess.run([
        'node', '--input-type=module', '-e',
        'import {verifyRuntime} from "./runtime.mjs"; await verifyRuntime();',
    ], cwd=root, text=True, capture_output=True)
    if preflight.returncode:
        raise SystemExit('Target preflight failed; no license file was read or installed. Check revision, image, mounts, project and port.')
    code = 'from authentik.root.install_id import get_install_id\nprint("RESULT:"+get_install_id())\n'
    if args.file:
        code = installation_code(args.file.read_text().strip())
    result = subprocess.run([
        'docker', 'exec', '-i', config['server'],
        '/ak-root/.venv/bin/python', '/manage.py', 'shell',
    ], input=code, text=True, capture_output=True)
    if result.returncode:
        raise SystemExit('License operation failed; output withheld to protect the supplied license. Confirm the Install ID and license with the issuer.')
    for line in result.stdout.splitlines():
        if line.startswith('RESULT:'):
            print(line)


if __name__ == '__main__':
    main()
