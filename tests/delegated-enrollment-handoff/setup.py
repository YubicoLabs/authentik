"""Prepare an isolated client state directory; never clone an Install ID or install a license."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess

ROOT = Path(__file__).resolve().parent
STATE = ROOT / '.state'
REVISION = 'f160496331400abac4ce0a4bec87669632dbac2f'

def inspect(kind, name):
    return json.loads(subprocess.check_output(['docker',kind,'inspect',name]))[0]

def refuse_existing_project(project, port):
    """Read-only checks before creating local state; Compose still owns launch-time checks."""
    label = 'label=com.docker.compose.project=' + project
    for command in (["container", "ls", "--all", "--quiet"],
                    ["network", "ls", "--quiet"], ["volume", "ls", "--quiet"]):
        existing = subprocess.check_output(['docker', *command, '--filter', label], text=True)
        if existing.strip():
            raise ValueError('Project already has Docker resources; choose a new project')
    expected = {
        'container': {project + '-server-1', project + '-worker-1', project + '-postgresql-1'},
        'network': {project + '_default'},
        'volume': {project + '_data', project + '_database'},
    }
    for kind, names in expected.items():
        options = ['--all'] if kind == 'container' else []
        field = '{{.Names}}' if kind == 'container' else '{{.Name}}'
        existing = subprocess.check_output(['docker', kind, 'ls', *options, '--format', field], text=True)
        if names.intersection(existing.splitlines()):
            raise ValueError('A Docker resource name would collide with this project')
    # Connect only to loopback; no listener/reservation is created by this check.
    # Another process can claim the port later, so Compose must still reject bind failures.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.25)
        if probe.connect_ex(('127.0.0.1', port)) == 0:
            raise ValueError('Loopback port is already accepting connections')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='mode',required=True)
    attach=sub.add_parser('attach',help='New fixture on an existing licensed isolated server; not a fresh server test')
    attach.add_argument('--server',required=True)
    attach.add_argument('--port',type=int,required=True)
    fresh=sub.add_parser('fresh',help='Create a new instance, which needs its own license')
    fresh.add_argument('--image',required=True)
    fresh.add_argument('--project',required=True)
    fresh.add_argument('--port',type=int,required=True)
    args=parser.parse_args()
    if not 1024<=args.port<=65535: parser.error('Use a nonprivileged TCP port')
    if args.mode=='attach':
        server=inspect('container',args.server)
        image=inspect('image',server['Image'])
        project=server['Config']['Labels']['com.docker.compose.project']
        if any(m['Type']=='bind' for m in server['Mounts']): parser.error('Source bind mounts are not supported')
        if server['NetworkSettings']['Ports'].get('9000/tcp') != [{'HostIp':'127.0.0.1','HostPort':str(args.port)}]: parser.error('Server must use the supplied loopback port')
    else:
        if not re.fullmatch(r'uat-[a-z0-9-]+',args.project): parser.error('Project name must start uat- and contain lowercase letters/digits/hyphens')
        try:
            refuse_existing_project(args.project, args.port)
        except ValueError as error:
            parser.error(str(error))
        image=inspect('image',args.image)
        project=args.project
        args.server=project+'-server-1'
    if image['Config']['Labels'].get('org.opencontainers.image.revision')!=REVISION: parser.error('Image is not the pinned upstream revision')
    STATE.mkdir(mode=0o700)
    config=dict(mode=args.mode,base=f'http://localhost:{args.port}',server=args.server,project=project,imageId=image['Id'],revision=REVISION,fixtureRoot='/tmp/delegated-handoff-'+secrets.token_hex(8))
    (STATE/'config.json').write_text(json.dumps(config,indent=2)+'\n')
    if args.mode=='fresh':
        env='PG_PASS='+secrets.token_hex(32)+'\nAUTHENTIK_SECRET_KEY='+secrets.token_hex(32)+'\n'
        fd=os.open(STATE/'instance.env',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'w') as f:f.write(env)
        common=dict(image=image['Id'],pull_policy='never',restart='no',environment={'AUTHENTIK_POSTGRESQL__HOST':'postgresql','AUTHENTIK_POSTGRESQL__NAME':'authentik','AUTHENTIK_POSTGRESQL__USER':'authentik','AUTHENTIK_POSTGRESQL__PASSWORD':'${PG_PASS:?required}','AUTHENTIK_SECRET_KEY':'${AUTHENTIK_SECRET_KEY:?required}','AUTHENTIK_ERROR_REPORTING__ENABLED':'false','AUTHENTIK_OUTPOSTS__DISABLE_EMBEDDED_OUTPOST':'true'},depends_on={'postgresql':{'condition':'service_healthy'}},volumes=['data:/data'])
        model=dict(name=project,services={'postgresql':dict(image='postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d',environment={'POSTGRES_DB':'authentik','POSTGRES_USER':'authentik','POSTGRES_PASSWORD':'${PG_PASS:?required}'},healthcheck={'test':['CMD-SHELL','pg_isready -d authentik -U authentik'],'interval':'2s','timeout':'5s','retries':30},volumes=['database:/var/lib/postgresql/data']), 'server':dict(common,command='server',ports=[f'127.0.0.1:{args.port}:9000']), 'worker':dict(common,command='worker')},volumes={'database':{},'data':{}})
        (STATE/'compose.json').write_text(json.dumps(model,indent=2)+'\n')
    print(f'Prepared {args.mode} mode; no server started and no fixtures created.')

if __name__=='__main__':main()
