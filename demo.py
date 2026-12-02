"""Полная учебная демонстрация без реального сбора трафика и отправки уведомлений."""
from pathlib import Path

from enhanced_monitoring import NetworkTrafficMonitoring
from roi import calculate_roi


def main():
    output = Path("outputs")
    output.mkdir(exist_ok=True)
    analyzer = NetworkTrafficMonitoring(audit_path=output / "audit_log.jsonl")
    analyzer.simulate_traffic_data(hours=24, users=50)
    analyzer.inject_synthetic_ddos(packets=1200)
    analyzer.analyze_traffic_patterns()
    analyzer.detect_policy_violations()
    findings = analyzer.detect_ddos()
    for finding in findings:
        print("\nВозможная DDoS-активность:", finding)
        print("Telegram (без отправки):", analyzer.send_notification(finding, "telegram", dry_run=True))
        print("Slack (без отправки):", analyzer.send_notification(finding, "slack", dry_run=True))
    analyzer.generate_security_report()
    analyzer.visualize_traffic()
    print("\nИтоги:", analyzer.summary())
    print("\nROI — учебный сценарий в USD:", calculate_roi())


if __name__ == "__main__":
    main()
