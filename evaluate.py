"""Controlled batch evaluation using synthetic authentication records."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import redirect_stdout
import io
import json
from main import analyze


def events(count, outcome='failure', interval=20):
    start = datetime(2026, 11, 26, 12, tzinfo=timezone.utc)
    return [json.dumps({'timestamp': (start + timedelta(seconds=i*interval)).isoformat(),
                        'ip': '192.0.2.10', 'outcome': outcome}) for i in range(count)]


def main():
    cases = [
        ('T01', '5 failures', events(5), [], 0, 'normal'),
        ('T02', '6 failures', events(6), ['warning'], 0, 'attack'),
        ('T03', '10 failures', events(10), ['warning'], 0, 'attack'),
        ('T04', '11 failures', events(11), ['warning', 'high'], 0, 'attack'),
        ('T05', '11 successes', events(11, 'success'), [], 0, 'normal'),
        ('T06', '11 failures, 90s apart', events(11, interval=90), [], 0, 'normal'),
        ('T07', 'Malformed JSON', ['not valid JSON'], [], 1, 'invalid'),
    ]
    passed = tp = attacks = fp = normal = 0
    print(f'{"Test":5} {"Scenario":25} {"Expected":15} {"Actual":15} Result')
    print('-'*76)
    with TemporaryDirectory() as folder:
        root = Path(folder)
        for ident, label, lines, expected, invalid, kind in cases:
            path = root / f'{ident}.jsonl'
            path.write_text('\n'.join(lines)+'\n', encoding='utf-8')
            with redirect_stdout(io.StringIO()):
                report = analyze(path, root / ident, 5, 6, 11)
            actual = [a['severity'] for a in report['alerts']]
            ok = actual == expected and report['invalid_events'] == invalid and report['valid_events'] == len(lines)-invalid
            passed += ok
            if kind == 'attack':
                attacks += 1
                tp += bool(actual)
            elif kind == 'normal':
                normal += 1
                fp += bool(actual)
            print(f'{ident:5} {label:25} {",".join(expected) or "none":15} {",".join(actual) or "none":15} {"PASS" if ok else "FAIL"}')
    print(f'\nScenarios passed: {passed}/{len(cases)}')
    print(f'Attack cases detected: {tp}/{attacks} ({100*tp/attacks:.1f}%)')
    print(f'False-positive cases: {fp}/{normal} ({100*fp/normal:.1f}%)')
    print('Malformed input is evaluated separately from normal/attack cases.')
    print('Synthetic, rule-defined scenarios only; not real-world accuracy.')
    return 0 if passed == len(cases) else 1


if __name__ == '__main__':
    raise SystemExit(main())
