"""Уведомления Telegram/Slack. По умолчанию безопасный режим предварительного просмотра.

Реальная отправка выполняется ТОЛЬКО при явном dry_run=False и наличии
переменных окружения, без хранения токенов в коде или репозитории.
"""

import json
import os
from urllib.request import Request, urlopen


def _post_json(url, payload):
    body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
    request = Request(url, data=body, headers={'Content-Type': 'application/json'}, method='POST')
    with urlopen(request, timeout=10) as response:
        return {'sent': True, 'status': response.status}


def notify_telegram(message, dry_run=True):
    """Готовит сообщение или вручную отправляет его Telegram Bot API."""
    if dry_run:
        return {'channel': 'telegram', 'sent': False, 'preview': message}
    token = os.environ.get('TELEGRAM_BOT_TOKEN', '').strip()
    chat_id = os.environ.get('TELEGRAM_CHAT_ID', '').strip()
    if not token or not chat_id:
        raise ValueError('Нужны TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID')
    result = _post_json(
        f'https://api.telegram.org/bot{token}/sendMessage',
        {'chat_id': chat_id, 'text': message},
    )
    return {'channel': 'telegram', **result}


def notify_slack(message, dry_run=True):
    """Готовит сообщение или вручную отправляет его через Slack webhook."""
    if dry_run:
        return {'channel': 'slack', 'sent': False, 'preview': message}
    webhook = os.environ.get('SLACK_WEBHOOK_URL', '').strip()
    if not webhook.startswith('https://hooks.slack.com/'):
        raise ValueError('Нужна переменная SLACK_WEBHOOK_URL с HTTPS webhook Slack')
    result = _post_json(webhook, {'text': message})
    return {'channel': 'slack', **result}
