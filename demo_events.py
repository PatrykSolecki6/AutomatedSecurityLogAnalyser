"""Append simulated failed authentication attempts for a safe live demonstration."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time


def main():
    parser = argparse.ArgumentParser(description='Append simulated authentication failures')
    parser.add_argument('--log', type=Path, default=Path('sample_logs/live_auth.jsonl'))
    parser.add_argument('--count', type=int, default=11)
    parser.add_argument('--delay', type=float, default=0.15)
    args = parser.parse_args()
    if args.count < 1 or args.delay < 0:
        parser.error('count must be positive and delay must be non-negative')
    args.log.parent.mkdir(parents=True, exist_ok=True)
    start = datetime.now(timezone.utc)
    with args.log.open('a', encoding='utf-8') as out:
        for i in range(args.count):
            event = {'timestamp': (start + timedelta(milliseconds=i)).isoformat(),
                     'ip': '192.0.2.10', 'outcome': 'failure'}
            out.write(json.dumps(event) + '\n')
            out.flush()
            print(f'Appended simulated failure {i+1}/{args.count}', flush=True)
            time.sleep(args.delay)


if __name__ == '__main__':
    main()
