import json
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from detection import Event
from monitor import LiveDetector, LogFollower, monitor


class LiveMonitoringTests(unittest.TestCase):
    def test_thresholds_and_independent_ips(self):
        d = LiveDetector()
        t = datetime(2026, 11, 11, tzinfo=timezone.utc)
        results = []
        for i in range(11):
            results += d.process(Event(t + timedelta(seconds=i), '192.0.2.10', 'failure'))
        self.assertEqual([x['severity'] for x in results], ['warning', 'high'])
        self.assertEqual(d.process(Event(t, '192.0.2.11', 'failure')), [])

    def test_expired_window_allows_new_incident(self):
        d = LiveDetector(warning=2, high=3)
        t = datetime(2026, 11, 11, tzinfo=timezone.utc)
        ip = '192.0.2.10'
        self.assertEqual(d.process(Event(t, ip, 'failure')), [])
        self.assertEqual(d.process(Event(t + timedelta(seconds=1), ip, 'failure'))[0]['severity'], 'warning')
        self.assertEqual(d.process(Event(t + timedelta(minutes=6), ip, 'failure')), [])
        self.assertEqual(d.process(Event(t + timedelta(minutes=6, seconds=1), ip, 'failure'))[0]['severity'], 'warning')

    def test_partial_lines_are_buffered(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'events.jsonl'
            p.write_bytes(b'')
            f = LogFollower(p)
            with p.open('ab') as out:
                out.write(b'{"ip":"192.0.2.10"')
            self.assertEqual(f.poll(), [])
            with p.open('ab') as out:
                out.write(b'}\n')
            self.assertEqual(len(f.poll()), 1)

    def test_monitor_new_events_and_invalid_record(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'events.jsonl'
            t = datetime(2026, 11, 11, tzinfo=timezone.utc)
            lines = [json.dumps({'timestamp': (t + timedelta(seconds=i)).isoformat(),
                                  'ip': '192.0.2.10', 'outcome': 'failure'}) for i in range(11)]
            p.write_text('\n'.join(lines) + '\nnot-json\n', encoding='utf-8')
            result = monitor(p, Path(td) / 'out', from_start=True, max_polls=1)
            self.assertEqual(result['valid_events'], 11)
            self.assertEqual(result['invalid_events'], 1)
            self.assertEqual(len(result['alerts']), 2)
            self.assertTrue((Path(td) / 'out/live_report.json').exists())


if __name__ == '__main__':
    unittest.main()
