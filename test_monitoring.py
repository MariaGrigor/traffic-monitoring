import json
import tempfile
import unittest
from pathlib import Path
import pandas as pd
from enhanced_monitoring import NetworkTrafficMonitoring
from roi import calculate_roi

class MonitoringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / "audit.jsonl"
        self.monitor = NetworkTrafficMonitoring(audit_path=self.log, pps_threshold=5)
        self.monitor.traffic_df = pd.DataFrame({
            "timestamp": pd.to_datetime(["2026-11-17 10:00:00"] * 6),
            "destination_ip": ["203.0.113.10"] * 6,
            "source_ip": [f"198.51.100.{i+1}" for i in range(6)],
            "protocol": ["HTTPS"] * 6, "port": [443] * 6,
            "size_bytes": [100] * 6, "department": ["Внешняя сеть"] * 6,
        })

    def test_ddos_detected(self):
        result = self.monitor.detect_ddos()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["packets_per_second"], 6)

    def test_no_ddos_with_higher_threshold(self):
        self.monitor.pps_threshold = 7
        self.assertEqual(self.monitor.detect_ddos(), [])

    def test_audit_writes_jsonl(self):
        self.monitor.audit("TEST", "Проверка")
        row = json.loads(self.log.read_text(encoding="utf-8").strip())
        self.assertEqual(row["event_type"], "TEST")

    def test_alert_is_only_preview(self):
        finding = self.monitor.detect_ddos()[0]
        p = self.monitor.prepare_notification(finding, "telegram")
        self.assertFalse(p["sent"])
        self.assertIn("chat_id", p["payload"])

    def test_invalid_notification_channel(self):
        with self.assertRaises(ValueError):
            self.monitor.prepare_notification({}, "email")

    def test_roi(self):
        result = calculate_roi()
        self.assertEqual(result["annual_benefit_usd"], 59950)
        self.assertAlmostEqual(result["roi_percent"], 49.88, places=2)

    def test_roi_invalid_probability(self):
        with self.assertRaises(ValueError):
            calculate_roi(incidents_probability_before=0.1, incidents_probability_after=0.2)

    def test_synthetic_burst(self):
        self.monitor.inject_synthetic_ddos(packets=5)
        self.assertEqual(len(self.monitor.traffic_df), 11)

if __name__ == "__main__":
    unittest.main()

# Дополнительные тесты уведомлений (без сетевых запросов)
class NotificationTests(unittest.TestCase):
    def test_telegram_preview(self):
        from notifications import notify_telegram
        self.assertEqual(notify_telegram('Тест')['sent'], False)

    def test_slack_preview(self):
        from notifications import notify_slack
        self.assertEqual(notify_slack('Тест')['sent'], False)

    def test_telegram_credentials_required(self):
        from unittest.mock import patch
        from notifications import notify_telegram
        with patch.dict('os.environ', {}, clear=True):
            with self.assertRaises(ValueError):
                notify_telegram('Тест', dry_run=False)

    def test_telegram_transport_mock(self):
        from unittest.mock import patch, MagicMock
        from notifications import notify_telegram
        response = MagicMock()
        response.__enter__.return_value.status = 200
        with patch.dict('os.environ', {'TELEGRAM_BOT_TOKEN': 'test-token', 'TELEGRAM_CHAT_ID': '123'}, clear=True):
            with patch('notifications.urlopen', return_value=response) as urlopen_mock:
                result = notify_telegram('Тест', dry_run=False)
        self.assertTrue(result['sent'])
        self.assertEqual(urlopen_mock.call_count, 1)

    def test_slack_transport_mock(self):
        from unittest.mock import patch, MagicMock
        from notifications import notify_slack
        response = MagicMock()
        response.__enter__.return_value.status = 200
        with patch.dict('os.environ', {'SLACK_WEBHOOK_URL': 'https://hooks.slack.com/services/TEST'}, clear=True):
            with patch('notifications.urlopen', return_value=response) as urlopen_mock:
                result = notify_slack('Тест', dry_run=False)
        self.assertTrue(result['sent'])
        self.assertEqual(urlopen_mock.call_count, 1)
