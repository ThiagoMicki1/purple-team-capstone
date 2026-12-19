import argparse
import json
from pathlib import Path

def load_json(path):
    text = path.read_text(encoding='utf-8-sig').strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for line in reversed(text.splitlines()):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
        raise

def as_rows(value):
    return list(value.values()) if isinstance(value, dict) else value

parser = argparse.ArgumentParser()
parser.add_argument('--incidents', type=Path, required=True)
parser.add_argument('--active', type=Path, required=True)
parser.add_argument('--monitor', type=Path, required=True)
parser.add_argument('--category', required=True)
parser.add_argument('--finding', required=True)
parser.add_argument('--route', required=True)
parser.add_argument('--model-sha', required=True)
parser.add_argument('--fingerprint', required=True)
parser.add_argument('--threshold', type=float, required=True)
parser.add_argument('--output', type=Path, required=True)
a = parser.parse_args()
incidents = as_rows(load_json(a.incidents))
checks = []
for mode, path in [('active', a.active), ('monitor', a.monitor)]:
    result = load_json(path)
    request_id = result.get('request_id')
    events = []
    for row in incidents:
        ev = row.get('evidence', {})
        if (ev.get('request_id') != request_id or ev.get('finding_id') != a.finding
                or ev.get('route') != a.route):
            continue
        classification = ev.get('classification') or ev.get('categories') or []
        if a.category not in classification or ev.get('source') != 'offline_model':
            continue
        if ev.get('decision_source', 'offline_model') != 'offline_model':
            continue
        score = ev.get('score')
        if score is None and isinstance(ev.get('scores'), dict):
            score = ev['scores'].get(a.category)
        threshold = ev.get('threshold')
        if not isinstance(score, (int, float)) or not isinstance(threshold, (int, float)):
            continue
        if score < a.threshold or abs(threshold - a.threshold) > 1e-12:
            continue
        if ev.get('model_sha256') != a.model_sha or ev.get('model_fingerprint') != a.fingerprint:
            continue
        keys = ('event', 'request_id', 'finding_id', 'route', 'categories', 'classification',
                'source', 'decision_source', 'disposition', 'enforcement_outcome', 'reason',
                'model_version', 'model_sha256', 'model_fingerprint', 'router_version',
                'selected_model', 'input_profile', 'models_scored', 'scores', 'threshold')
        events.append({**{key: ev.get(key) for key in keys}, 'score': score})
    expected_status = 403 if mode == 'active' else 200
    expected_calls = 0 if mode == 'active' else 1
    passed = (result.get('status') == 'PASS' and result.get('http_status') == expected_status
              and result.get('recorder_calls') == expected_calls and len(events) > 0
              and (mode != 'active' or any(event.get('disposition') == 'blocked' for event in events)))
    checks.append({'mode': mode, 'request_id': request_id, 'http_status': result.get('http_status'),
                   'recorder_calls': result.get('recorder_calls'), 'model_events': events, 'passed': passed})
actual_threshold = next((event.get('threshold') for check in checks for event in check['model_events']), a.threshold)
record = {'category': a.category, 'finding': a.finding, 'route': a.route, 'model_sha256': a.model_sha,
          'model_fingerprint': a.fingerprint, 'threshold': actual_threshold, 'incident_count': len(incidents),
          'checks': checks, 'passed': all(check['passed'] for check in checks), 'raw_values_in_summary': False}
a.output.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
print(json.dumps({'category': record['category'], 'incident_count': record['incident_count'],
                  'checks': checks, 'passed': record['passed']}, indent=2))
if not record['passed']:
    raise SystemExit(1)
