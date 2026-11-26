"""Optional Discord notifications; failures do not interrupt analysis."""
import json
import logging
from urllib.request import Request, urlopen


def notify_discord(alert: dict, webhook_url: str, timeout: float = 5.0) -> bool:
    message = (f"Security alert [{alert['severity'].upper()}] — "
               f"IP {alert['source_ip']}: {alert['reason']} "
               f"at {alert['timestamp']}")
    request = Request(webhook_url, data=json.dumps({'content': message}).encode('utf-8'),
                      headers={'Content-Type': 'application/json', 'User-Agent': 'SecurityLogMonitor/1.0'}, method='POST')
    try:
        with urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 300
    except Exception as exc:
        logging.warning('Discord notification failed: %s', exc)
        return False
