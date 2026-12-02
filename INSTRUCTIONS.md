# Запуск и проверка проекта

Исходный файл `network_traffic.py`, а также `README.md` и `requirements.txt` сохраняются без изменений. Дополнения реализованы в новых файлах.

## Запуск в Google Colab

Откройте `run_in_colab.ipynb` в GitHub и нажмите **Open in Colab** (либо откройте его по адресу `https://colab.research.google.com/github/MariaGrigor/traffic-monitoring/blob/main/run_in_colab.ipynb`). В меню выберите **Среда выполнения → Выполнить все**. Ноутбук загружает исходные файлы с GitHub, устанавливает библиотеки, запускает демонстрацию и тесты.

## Запуск на компьютере

```bash
python -m pip install -r requirements.txt
python demo.py
python -m unittest -v test_monitoring
```

Будут созданы: `network_traffic_analysis.png` (графики) и `outputs/audit_log.jsonl` (журнал). Пример искусственной DDoS-активности: 1200 событий за одну секунду при пороге 1000 событий/с. Это демонстрационная пороговая эвристика, а не доказательство атаки.

## Telegram и Slack

В демонстрации уведомления формируются с параметром `dry_run=True`; **никакие сообщения не отправляются**. Код поддерживает единичную реальную HTTPS-отправку после ручной настройки окружения и явного переключения на `dry_run=False`. Переменные окружения: `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `SLACK_WEBHOOK_URL`. Не публикуйте токены и вебхуки на GitHub. Боты и каналы не запускаются автоматически, расписаний и фонового мониторинга нет.

## Расчёт ROI

`python roi.py` выводит учебный сценарий: предотвращённые ожидаемые потери $24 950, экономия на простое $20 000, сокращение прочих потерь $15 000, совокупный эффект $59 950, годовые затраты $40 000, ROI = 49,88 %. Исходный показатель средней мировой стоимости утечки $4,99 млн взят из IBM/Ponemon Institute, 2026; остальные параметры — учебные допущения, не реальные данные компании «ТехноПрофи».

Источник: https://newsroom.ibm.com/2026-07-29-ibm-study-one-in-four-malicious-breaches-are-ai-enabled%2C-costing-companies-6-million-on-average
