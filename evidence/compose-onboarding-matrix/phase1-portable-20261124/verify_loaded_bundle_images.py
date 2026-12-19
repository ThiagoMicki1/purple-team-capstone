import argparse
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--container', required=True, help='outer container hosting the isolated Docker engine')
parser.add_argument('--report', type=Path, required=True)
args = parser.parse_args()
bundle = Path(r'C:\Users\Thiago Micki\School\Purple Team Artifacts\purple-team-phase1-portable-20261124-rebuilt')
manifest = json.loads((bundle / 'artifact-manifest.json').read_text(encoding='utf-8'))
container = args.container
def run(*args):
    return subprocess.run(['wsl', '-d', 'Ubuntu', '--', 'docker', 'exec', container, *args],
                          text=True, capture_output=True, check=True).stdout.strip()
rows=[]
for image in manifest['images']:
    actual = run('docker', 'image', 'inspect', '--format', '{{.Id}}', image['reference'])
    rows.append({'reference': image['reference'], 'expected_image_id': image['image_id'],
                 'actual_image_id': actual, 'matches': actual == image['image_id']})
record = {'recorded_utc': datetime.now(timezone.utc).isoformat(), 'bundle_archive_sha256': manifest['image_bundle']['sha256'],
          'engine_server': run('docker', 'info', '--format', '{{.ServerVersion}} {{.Driver}}'),
          'loaded_image_count': len(run('docker', 'image', 'ls', '-q').splitlines()),
          'expected_count': len(rows), 'images': rows, 'passed': len(rows) == 10 and all(r['matches'] for r in rows)}
output = args.report.resolve()
output.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'output': str(output), 'engine_server': record['engine_server'], 'loaded_image_count': record['loaded_image_count'], 'verified': sum(r['matches'] for r in rows), 'expected': len(rows), 'passed': record['passed']}, indent=2))
if not record['passed']:
    raise SystemExit(1)


