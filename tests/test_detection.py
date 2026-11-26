import unittest
from datetime import datetime, timedelta, timezone
from detection import Event, detect, parse_event


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.t = datetime(2026, 11, 11, 12, 0, tzinfo=timezone.utc)

    def failures(self, count, ip='192.0.2.10', interval_seconds=20):
        return [Event(self.t + timedelta(seconds=i * interval_seconds), ip, 'failure')
                for i in range(count)]

    def test_normal_activity(self):
        self.assertEqual(detect([Event(self.t, '192.0.2.10', 'success')]), [])

    def test_warning(self):
        self.assertEqual([a['severity'] for a in detect(self.failures(6))], ['warning'])

    def test_high(self):
        self.assertEqual([a['severity'] for a in detect(self.failures(11))], ['warning', 'high'])

    def test_spread_out_failures(self):
        self.assertEqual(detect(self.failures(11, interval_seconds=90)), [])

    def test_separate_ips(self):
        self.assertEqual(detect(self.failures(5, '192.0.2.1') + self.failures(5, '192.0.2.2')), [])

    def test_invalid_record(self):
        with self.assertRaises(ValueError):
            parse_event('{"timestamp":"2026-11-11T12:00:00Z","ip":"invalid","outcome":"failure"}')

    def test_out_of_order_events(self):
        self.assertEqual(len(detect(list(reversed(self.failures(11))))), 2)


if __name__ == '__main__':
    unittest.main()
