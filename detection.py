"""Parse authentication events and detect repeated failures per source IP."""
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    ip: str
    outcome: str


def parse_event(line: str) -> Event:
    """Parse a JSON-lines event with ISO 8601 timestamp, IP, and outcome."""
    data = json.loads(line)
    if not isinstance(data, dict):
        raise ValueError('Event must be a JSON object')
    ts = datetime.fromisoformat(data['timestamp'].replace('Z', '+00:00'))
    if ts.tzinfo is None:
        raise ValueError('Timestamp must include timezone')
    ip = str(ip_address(data['ip']))
    outcome = data['outcome']
    if outcome not in ('success', 'failure'):
        raise ValueError('Outcome must be success or failure')
    return Event(ts.astimezone(timezone.utc), ip, outcome)


def detect(events: list[Event], window_minutes: int = 5,
           warning_threshold: int = 6, high_threshold: int = 11) -> list[dict]:
    """Return one warning and one high alert at most per IP per dataset.

    Events are sorted by timestamp. Repeated failures are counted over an
    inclusive rolling window. A success does not reset the failure history.
    """
    if window_minutes <= 0 or warning_threshold <= 0 or high_threshold <= warning_threshold:
        raise ValueError('Thresholds must be positive, with high greater than warning')
    history = defaultdict(deque)
    alerted = defaultdict(set)
    alerts = []
    for event in sorted(events, key=lambda e: e.timestamp):
        if event.outcome != 'failure':
            continue
        q = history[event.ip]
        cutoff = event.timestamp - timedelta(minutes=window_minutes)
        while q and q[0] < cutoff:
            q.popleft()
        q.append(event.timestamp)
        count = len(q)
        for severity, threshold in (('warning', warning_threshold), ('high', high_threshold)):
            if count >= threshold and severity not in alerted[event.ip]:
                alerted[event.ip].add(severity)
                alerts.append({
                    'timestamp': event.timestamp.isoformat(),
                    'source_ip': event.ip,
                    'severity': severity,
                    'failure_count': count,
                    'window_minutes': window_minutes,
                    'reason': f'{count} failed logins within {window_minutes} minutes',
                })
    return alerts
