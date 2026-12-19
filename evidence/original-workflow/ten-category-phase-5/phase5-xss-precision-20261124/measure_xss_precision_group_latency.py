"""Measure grouped XSS latency on frozen development rows; emit no input values."""
import hashlib
import json
import math
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

import joblib

HERE = Path('/evidence')
DEV = Path('/dev/development-evaluation-rows.json')
sys.path.insert(0, '/runtime')
sys.path.insert(0, '/protection')
from offline_detector import Detector, request_text
import xss_candidate_runtime as xss_runtime


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def p95(values):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(.95 * len(ordered)) - 1)] if ordered else None


def metric(rows, times):
    pos = [row for row in rows if row['label'] == 'xss']
    benign = [row for row in rows if row['label'] == 'benign']
    tp = sum(row['detected'] for row in pos)
    fp = sum(row['detected'] for row in benign)
    fn, tn = len(pos) - tp, len(benign) - fp
    return {
        'rows': len(rows), 'positives': len(pos), 'benign': len(benign),
        'tp': tp, 'fn': fn, 'fp': fp, 'tn': tn,
        'precision': tp / (tp + fp) if tp + fp else None,
        'recall': tp / len(pos) if pos else None,
        'false_positive_rate': fp / len(benign) if benign else None,
        'no_score_total': sum(row['no_score'] for row in rows),
        'no_score_positives': sum(row['no_score'] for row in pos),
        'latency_ms': {'median': statistics.median(times), 'p95_nearest_rank': p95(times),
                       'max': max(times), 'scored': len(times)},
    }


def main():
    split_manifest = json.loads((HERE / 'xss-precision-split-manifest.json').read_text())
    expected = split_manifest['split_file_hashes']['development_evaluation']
    if sha(DEV) != expected:
        raise ValueError('Frozen development evaluation split hash changed')
    rows = json.loads(DEV.read_text(encoding='utf-8'))['rows']
    selector = json.loads((HERE / 'xss-precision-development-margin90.json').read_text())
    baseline = Detector(Path('/bundle'))
    configs = {}
    original_threshold = float(baseline.contract['thresholds']['xss'])
    configs['frozen_request_model'] = (original_threshold, lambda row: baseline.score(
        {'method': row['method'], 'target': row['target'], 'body': row['body']})['scores']['xss'])
    configs['lower_threshold_request_model'] = (0.12230724995156012, lambda row: baseline.score(
        {'method': row['method'], 'target': row['target'], 'body': row['body']})['scores']['xss'])
    combined_text = lambda row: request_text(row) + '\n' + row['value']
    for name, meta in selector['development_candidates'].items():
        model_path = HERE / 'artifacts' / f'{name}-model.joblib'
        vectorizer_path = HERE / 'artifacts' / f'{name}-vectorizer.joblib'
        saved = json.loads((HERE / 'xss-precision-development-comparison.json').read_text())
        if name in saved['candidate_results']:
            hashes = saved['candidate_results'][name]['artifacts']
        else:
            hashes = meta['artifacts']
        if sha(model_path) != hashes['model_sha256'] or sha(vectorizer_path) != hashes['vectorizer_sha256']:
            raise ValueError(f'Frozen candidate digest mismatch: {name}')
        model, vectorizer = joblib.load(model_path), joblib.load(vectorizer_path)
        classes = list(model.classes_)
        index = classes.index(True) if True in classes else classes.index(1)
        representation = meta.get('representation', 'combined' if name == 'combined_context_and_decoded' else None)
        if not representation:
            representation = saved['candidate_results'][name]['representation']
        if representation == 'context':
            score_fn = lambda row, m=model, v=vectorizer, i=index: float(m.predict_proba(v.transform([request_text(row)]))[0][i])
        elif representation == 'decoded':
            def score_fn(row, m=model, v=vectorizer, i=index):
                value = xss_runtime.decode_query_value(row['method'], row['target'])
                if value is None:
                    return None
                return float(m.predict_proba(v.transform([value]))[0][i])
        else:
            score_fn = lambda row, m=model, v=vectorizer, i=index: float(m.predict_proba(v.transform([combined_text(row)]))[0][i])
        configs[name] = (float(meta['threshold']), score_fn)

    reports = {}
    for name, (threshold, score_fn) in configs.items():
        score_fn(rows[0])  # Warm up imports, model and sparse transform before timing.
        measured = []
        for row in rows:
            started = time.perf_counter_ns()
            score = score_fn(row)
            elapsed = (time.perf_counter_ns() - started) / 1_000_000
            measured.append({
                'label': row['label'], 'source_type': row['source_type'],
                'input_group': row['input_group'], 'pattern_family': row['pattern_family'],
                'detected': score is not None and score >= threshold,
                'no_score': score is None, 'latency_ms': elapsed,
            })
        groups = {}
        for field, selection in (
            ('source_type', measured),
            ('input_group', measured),
            ('pattern_family', [row for row in measured if row['label'] == 'xss']),
        ):
            buckets = defaultdict(list)
            for row in selection:
                buckets[row[field]].append(row)
            groups[field] = {key: metric(bucket, [row['latency_ms'] for row in bucket])
                             for key, bucket in sorted(buckets.items())}
        reports[name] = {
            'threshold': threshold,
            'overall': metric(measured, [row['latency_ms'] for row in measured]),
            'by_source_type': groups['source_type'],
            'by_input_group': groups['input_group'],
            'by_positive_pattern_family': groups['pattern_family'],
        }
    report = {
        'status': 'PASS_REDACTED_GROUPED_DEVELOPMENT_LATENCY',
        'development_rows_sha256': expected,
        'development_rows': len(rows),
        'split_manifest_sha256': sha(HERE / 'xss-precision-split-manifest.json'),
        'model_version': 'p5-xss-decoded-q-char-v1-20261124',
        'model_sha256': '700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5',
        'vectorizer_sha256': 'ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed',
        'scorer_image_id': 'sha256:1a7e49ecb79dc567f6c9b989c8d356d2c1f94790e7f8461517222e9334e8092d',
        'p95_method': 'nearest-rank; one warm-up row excluded from timed measures',
        'raw_values_emitted': False,
        'original_capstone_holdouts_opened': False,
        'configurations': reports,
    }
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))


if __name__ == '__main__':
    main()
