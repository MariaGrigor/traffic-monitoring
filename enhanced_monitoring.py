"""Расширение учебного примера преподавателя: DDoS, аудит и безопасные макеты оповещений."""

import json
from datetime import datetime
from pathlib import Path
import pandas as pd
from network_traffic import NetworkTrafficAnalyzer
from notifications import notify_telegram, notify_slack


class NetworkTrafficMonitoring(NetworkTrafficAnalyzer):
    """Работает с имитацией событий; не перехватывает пакеты реальной сети."""

    def __init__(self, company_name="ТехноПрофи", audit_path="audit_log.jsonl", pps_threshold=1000):
        super().__init__(company_name)
        if pps_threshold < 1:
            raise ValueError("Порог пакетов в секунду должен быть положительным")
        self.audit_path = Path(audit_path)
        self.pps_threshold = pps_threshold
        self.ddos_events = []
        self.notification_previews = []

    def audit(self, event_type, details, severity="INFO"):
        """Дописывает одну запись в JSONL-журнал аудита."""
        entry = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "event_type": str(event_type),
            "severity": str(severity),
            "details": str(details),
        }
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def inject_synthetic_ddos(self, packets=1200, destination="203.0.113.10"):
        """Добавляет искусственный пик трафика к одному адресу за секунду."""
        if packets < 1:
            raise ValueError("Число пакетов должно быть положительным")
        if not hasattr(self, "traffic_df") or self.traffic_df.empty:
            raise ValueError("Сначала сгенерируйте обычный трафик")
        start = pd.Timestamp(self.traffic_df["timestamp"].max()).floor("s") + pd.Timedelta(seconds=2)
        burst = pd.DataFrame({
            "timestamp": [start] * packets,
            "source_ip": [f"198.51.100.{1 + i % 200}" for i in range(packets)],
            "destination_ip": [destination] * packets,
            "protocol": ["HTTPS"] * packets,
            "port": [443] * packets,
            "size_bytes": [512] * packets,
            "department": ["Внешняя сеть"] * packets,
        })
        self.traffic_df = pd.concat([self.traffic_df, burst], ignore_index=True).sort_values("timestamp")
        self.audit("SIMULATION", f"Добавлено {packets} искусственных пакетов к {destination}")
        return burst

    def detect_ddos(self):
        """Отмечает секунды с числом событий выше заданного порога на целевой IP."""
        if not hasattr(self, "traffic_df") or self.traffic_df.empty:
            raise ValueError("Нет данных трафика")
        work = self.traffic_df.copy()
        work["second"] = pd.to_datetime(work["timestamp"]).dt.floor("s")
        counts = work.groupby(["destination_ip", "second"]).size().reset_index(name="packets_per_second")
        suspects = counts[counts["packets_per_second"] >= self.pps_threshold]
        results = []
        for row in suspects.itertuples(index=False):
            finding = {
                "type": "POSSIBLE_DDOS",
                "destination_ip": row.destination_ip,
                "second": row.second.isoformat(),
                "packets_per_second": int(row.packets_per_second),
                "severity": "HIGH",
            }
            results.append(finding)
            self.audit("POSSIBLE_DDOS", f"Цель={finding['destination_ip']}, событий/с={finding['packets_per_second']}", "HIGH")
        self.ddos_events = results
        return results

    def detect_policy_violations(self):
        """Оставляет исходные проверки и записывает их результаты в аудит."""
        violations = super().detect_policy_violations()
        for v in violations:
            self.audit(v["type"], v["details"], v["severity"])
        return violations

    def prepare_notification(self, finding, channel="telegram"):
        """Готовит текст и демонстрационный payload; ничего не отправляет по сети."""
        if channel not in {"telegram", "slack"}:
            raise ValueError("Поддерживаются только telegram и slack")
        message = (
            f"[HIGH] Возможная DDoS-активность: {finding['destination_ip']}; "
            f"{finding['packets_per_second']} событий/с, {finding['second']}. "
            "Требуется проверка специалистом."
        )
        payload = {"text": message}
        if channel == "telegram":
            payload = {"chat_id": "<CHAT_ID>", "text": message}
        preview = {"channel": channel, "payload": payload, "sent": False}
        self.notification_previews.append(preview)
        self.audit("ALERT_PREVIEW", f"Подготовлен макет сообщения для {channel}")
        return preview

    def send_notification(self, finding, channel="telegram", dry_run=True):
        """Уведомление об угрозе. По умолчанию сетевые запросы не выполняются."""
        message = (
            f"[HIGH] Возможная DDoS-активность: {finding['destination_ip']}; "
            f"{finding['packets_per_second']} событий/с, {finding['second']}. "
            "Требуется проверка специалистом."
        )
        if channel == "telegram":
            result = notify_telegram(message, dry_run=dry_run)
        elif channel == "slack":
            result = notify_slack(message, dry_run=dry_run)
        else:
            raise ValueError("Поддерживаются только telegram и slack")
        self.audit("NOTIFICATION", f"Канал={channel}; отправлено={result['sent']}")
        return result

    def summary(self):
        """Краткая сводка для учебного отчёта."""
        return {
            "company": self.company_name,
            "events": len(self.traffic_df),
            "policy_violations": len(self.policy_violations),
            "possible_ddos": len(self.ddos_events),
            "notification_previews": len(self.notification_previews),
            "audit_file": str(self.audit_path),
        }
