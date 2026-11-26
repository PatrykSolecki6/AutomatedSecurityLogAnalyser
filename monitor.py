"""Incremental monitoring of appended JSONL authentication events."""
from collections import defaultdict, deque
from datetime import timedelta
import json
from pathlib import Path
import time

from detection import parse_event


class LiveDetector:
    """Per-IP rolling counters; events must arrive in chronological order per IP."""
    def __init__(self, window=5, warning=6, high=11):
        if window <= 0 or warning <= 0 or high <= warning:
            raise ValueError('Thresholds must be positive and high must exceed warning')
        self.window, self.warning, self.high = window, warning, high
        self.history = defaultdict(deque)
        self.last_seen = {}
        self.alerted = defaultdict(set)

    def process(self, event):
        if event.outcome != 'failure':
            return []
        previous = self.last_seen.get(event.ip)
        if previous is not None and event.timestamp < previous:
            raise ValueError('Out-of-order timestamp for source IP')
        self.last_seen[event.ip] = event.timestamp
        q = self.history[event.ip]
        cutoff = event.timestamp - timedelta(minutes=self.window)
        while q and q[0] < cutoff:
            q.popleft()
        if not q:
            self.alerted[event.ip].clear()  # New incident after the prior window expires
        q.append(event.timestamp)
        result = []
        for severity, threshold in (('warning', self.warning), ('high', self.high)):
            if len(q) >= threshold and severity not in self.alerted[event.ip]:
                self.alerted[event.ip].add(severity)
                result.append({'timestamp': event.timestamp.isoformat(), 'source_ip': event.ip,
                               'severity': severity, 'failure_count': len(q),
                               'window_minutes': self.window,
                               'reason': f'{len(q)} failed logins within {self.window} minutes'})
        return result


class LogFollower:
    """Read complete appended lines; ignore existing content when starting at EOF."""
    def __init__(self, path: Path, from_start=False):
        self.path = Path(path)
        self.position = 0 if from_start else self.path.stat().st_size
        self.partial = b''
        stat = self.path.stat()
        self.file_id = (stat.st_dev, stat.st_ino)
        self.line_number = 0

    def poll(self):
        stat = self.path.stat()
        current_id = (stat.st_dev, stat.st_ino)
        if current_id != self.file_id or stat.st_size < self.position:
            self.position, self.partial, self.line_number = 0, b'', 0
            self.file_id = current_id
        with self.path.open('rb') as stream:
            stream.seek(self.position)
            data = stream.read()
            self.position = stream.tell()
        chunks = (self.partial + data).split(b'\n')
        self.partial = chunks.pop()
        result = []
        for chunk in chunks:
            self.line_number += 1
            result.append((self.line_number, chunk.decode('utf-8', errors='replace').rstrip('\r')))
        return result


def monitor(path, output_dir, window=5, warning=6, high=11, webhook='', interval=1.0,
            from_start=False, max_polls=None):
    """Poll until Ctrl+C; reports persist after each poll."""
    from alerts import notify_discord
    from datetime import datetime, timezone
    import logging
    follower = LogFollower(path, from_start=from_start)
    detector = LiveDetector(window, warning, high)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / 'live_report.json'
    invalid_path = output_dir / 'live_invalid_records.json'
    alerts, invalid, delivery = [], [], []
    valid = 0

    def save():
        report = {'generated_at': datetime.now(timezone.utc).isoformat(),
                  'source_file': str(path), 'valid_events': valid,
                  'invalid_events': len(invalid), 'alerts': alerts,
                  'notification_attempts': delivery,
                  'note': 'Request duration is not end-to-end notification delivery delay.'}
        report_path.write_text(json.dumps(report, indent=2), encoding='utf-8')
        invalid_path.write_text(json.dumps(invalid, indent=2), encoding='utf-8')

    print(f'Monitoring {path} (Ctrl+C to stop). Existing lines: {"included" if from_start else "skipped"}.', flush=True)
    polls = 0
    try:
        while max_polls is None or polls < max_polls:
            changed = False
            for line_number, line in follower.poll():
                if not line.strip():
                    continue
                changed = True
                try:
                    event = parse_event(line)
                    found = detector.process(event)
                    valid += 1
                except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                    invalid.append({'line': line_number, 'reason': str(exc), 'raw': line})
                    continue
                for alert in found:
                    alerts.append(alert)
                    print(f"[{alert['severity'].upper()}] {alert['source_ip']}: {alert['reason']}", flush=True)
                    if webhook and alert['severity'] == 'high':
                        started = time.perf_counter()
                        success = notify_discord(alert, webhook)
                        delivery.append({'source_ip': alert['source_ip'], 'success': success,
                                         'request_duration_ms': round((time.perf_counter()-started)*1000, 2)})
                        print(f'Discord request: {"accepted" if success else "failed"}', flush=True)
            if changed:
                save()
            polls += 1
            if max_polls is None or polls < max_polls:
                time.sleep(interval)
    except KeyboardInterrupt:
        print('\nMonitoring stopped.', flush=True)
    finally:
        save()
    return {'valid_events': valid, 'invalid_events': len(invalid), 'alerts': alerts,
            'notification_attempts': delivery}
