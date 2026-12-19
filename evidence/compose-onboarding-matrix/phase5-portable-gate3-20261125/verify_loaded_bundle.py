import argparse, hashlib, json, subprocess
from pathlib import Path

def run(*argv):
    result = subprocess.run(argv, text=True, capture_output=True, check=True)
    return result.stdout.strip()

parser = argparse.ArgumentParser()
parser.add_argument('--bundle', type=Path, required=True)
parser.add_argument('--report', type=Path, required=True)
args = parser.parse_args()
manifest = json.loads((args.bundle / 'artifact-manifest.json').read_text(encoding='utf-8'))
archive = args.bundle / manifest['image_bundle']['file']
actual_hash = hashlib.sha256(archive.read_bytes()).hexdigest()
rows = []
for row in manifest['images']:
    actual = run('docker', 'image', 'inspect', '--format', '{{.Id}}', row['reference'])
    rows.append({'reference': row['reference'], 'expected_image_id': row['image_id'],
                 'actual_image_id': actual, 'matches': actual == row['image_id']})
record = {'archive_sha256': actual_hash, 'manifest_archive_sha256': manifest['image_bundle']['sha256'],
          'archive_hash_matches': actual_hash == manifest['image_bundle']['sha256'],
          'engine_server': run('docker', 'info', '--format', '{{.ServerVersion}} {{.Driver}}'),
          'loaded_image_count': len(run('docker', 'image', 'ls', '-q').splitlines()),
          'images': rows, 'verified_count': sum(x['matches'] for x in rows),
          'expected_count': len(rows), 'passed': actual_hash == manifest['image_bundle']['sha256']
          and len(rows) == 10 and all(x['matches'] for x in rows)}
args.report.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'engine_server': record['engine_server'], 'loaded_image_count': record['loaded_image_count'],
                  'verified_count': record['verified_count'], 'expected_count': record['expected_count'],
                  'archive_hash_matches': record['archive_hash_matches'], 'passed': record['passed']}, indent=2))
if not record['passed']: raise SystemExit(1)
