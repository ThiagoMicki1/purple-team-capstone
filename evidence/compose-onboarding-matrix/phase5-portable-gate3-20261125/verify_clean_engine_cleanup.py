import json, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path

parser_args=sys.argv[1:]
if len(parser_args)!=3: raise SystemExit('usage: verify_clean_engine_cleanup.py DIND_CONTAINER REPORT_PATH GATE_CHECKOUT')
container, report_path, checkout=parser_args

def inside(*args):
    result=subprocess.run(['docker','exec',container,'docker',*args],text=True,capture_output=True,check=True)
    return [line for line in result.stdout.splitlines() if line.strip()]
all_containers=inside('ps','-a','-q')
all_volumes=inside('volume','ls','-q')
projects=[]
for project in ('purple-gate3-sqli-20261125','purple-gate3-xss-20261125'):
    projects.append({'project':project,
        'containers':inside('ps','-a','-q','--filter',f'label=com.docker.compose.project={project}'),
        'volumes':inside('volume','ls','-q','--filter',f'label=com.docker.compose.project={project}'),
        'networks':inside('network','ls','-q','--filter',f'label=com.docker.compose.project={project}')})
status=subprocess.run(['docker','exec','--workdir','/work/gate-lab',container,'git','status','--porcelain'],text=True,capture_output=True,check=True).stdout.strip()
record={'recorded_utc':datetime.now(timezone.utc).isoformat(),'inner_all_containers':len(all_containers),
        'inner_all_volumes':len(all_volumes),'default_networks_only':len(inside('network','ls','--format','{{.Name}}'))==3,
        'gate_projects':projects,'installer_checkout_clean':not status,
        'passed':not all_containers and not all_volumes and all(not p['containers'] and not p['volumes'] and not p['networks'] for p in projects) and not status}
Path(report_path).write_text(json.dumps(record,indent=2)+'\n',encoding='utf-8')
print(json.dumps(record,indent=2))
if not record['passed']: raise SystemExit(1)
