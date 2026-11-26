"""CLI for a simulated authentication log monitoring and alerting system."""
import argparse
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import time

from alerts import notify_discord
from detection import detect, parse_event


def analyze(path: Path, output_dir: Path, window: int, warning: int, high: int,
            webhook: str = '') -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    events, invalid = [], []
    with path.open(encoding='utf-8') as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                events.append(parse_event(line))
            except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                invalid.append({'line': number, 'reason': str(exc), 'raw': line.rstrip('\n')})
    alerts = detect(events, window, warning, high)
    delivery = []
    for alert in alerts:
        print(f"[{alert['severity'].upper()}] {alert['source_ip']}: {alert['reason']}")
        if webhook and alert['severity'] == 'high':
            start = time.perf_counter()
            success = notify_discord(alert, webhook)
            delivery.append({'source_ip': alert['source_ip'], 'success': success,
                             'request_duration_ms': round((time.perf_counter() - start) * 1000, 2)})
    report = {'generated_at': datetime.now(timezone.utc).isoformat(),
              'source_file': str(path), 'valid_events': len(events),
              'invalid_events': len(invalid), 'alerts': alerts,
              'notification_attempts': delivery,
              'note': 'Notification request duration is not end-to-end delivery delay.'}
    (output_dir / 'report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    (output_dir / 'invalid_records.json').write_text(json.dumps(invalid, indent=2), encoding='utf-8')
    print(f"Processed {len(events)} valid events; {len(invalid)} invalid records; {len(alerts)} alerts.")
    print(f"Reports saved in: {output_dir.resolve()}")
    return report


def main():
    parser = argparse.ArgumentParser(description='Automated Security Log Analysis and Alerting System')
    parser.add_argument('--log', type=Path, default=Path('sample_logs/auth.jsonl'))
    parser.add_argument('--output', type=Path, default=Path('output'))
    parser.add_argument('--window', type=int, default=5, help='Rolling window in minutes')
    parser.add_argument('--warning', type=int, default=6)
    parser.add_argument('--high', type=int, default=11)
    parser.add_argument('--discord', action='store_true', help='Enable Discord for high alerts')
    parser.add_argument('--monitor', action='store_true', help='Continuously monitor appended log lines')
    parser.add_argument('--from-start', action='store_true', help='In monitor mode, process existing lines too')
    parser.add_argument('--interval', type=float, default=1.0, help='Monitor polling interval in seconds')
    args = parser.parse_args()
    logging.basicConfig(filename='notification_errors.log', level=logging.WARNING,
                        format='%(asctime)s %(levelname)s %(message)s')
    webhook = os.environ.get('DISCORD_WEBHOOK_URL', '') if args.discord else ''
    if args.discord and not webhook:
        parser.error('Set DISCORD_WEBHOOK_URL before using --discord')
    try:
        if args.monitor:
            if args.interval <= 0:
                parser.error('--interval must be positive')
            from monitor import monitor
            monitor(args.log, args.output, args.window, args.warning, args.high, webhook,
                    interval=args.interval, from_start=args.from_start)
        else:
            analyze(args.log, args.output, args.window, args.warning, args.high, webhook)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
