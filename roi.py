"""Учебный сценарный расчёт ROI по заданию лекции № 7.

В качестве внешнего ориентира используется средняя мировая стоимость утечки данных
в исследовании IBM/Ponemon Institute 2026: 4,99 млн USD. Параметры вероятностей,
простоев и затрат являются допущениями, а не данными «ТехноПрофи».
Источник: https://newsroom.ibm.com/2026-07-29-ibm-study-one-in-four-malicious-breaches-are-ai-enabled%2C-costing-companies-6-million-on-average
"""


def calculate_roi(
    incident_cost_usd=4_990_000,
    incidents_probability_before=0.020,
    incidents_probability_after=0.015,
    downtime_hours_before=30,
    downtime_hours_after=20,
    cost_per_downtime_hour_usd=2_000,
    non_breach_leak_losses_before_usd=40_000,
    non_breach_leak_losses_after_usd=25_000,
    annual_solution_cost_usd=40_000,
):
    """Вычисляет годовой ROI; все денежные значения в USD.

    Дополнительные потери от утечек представляют отдельные события, не входящие
    в расчёт вероятности крупной утечки, чтобы избежать двойного счёта.
    """
    probabilities = (incidents_probability_before, incidents_probability_after)
    if not all(0 <= p <= 1 for p in probabilities):
        raise ValueError("Вероятности должны находиться в диапазоне от 0 до 1")
    if incidents_probability_after > incidents_probability_before:
        raise ValueError("Вероятность после внедрения не должна превышать исходную")

    money_or_hours = [
        incident_cost_usd, downtime_hours_before, downtime_hours_after,
        cost_per_downtime_hour_usd, non_breach_leak_losses_before_usd,
        non_breach_leak_losses_after_usd, annual_solution_cost_usd,
    ]
    if any(n < 0 for n in money_or_hours):
        raise ValueError("Денежные величины и продолжительность не могут быть отрицательными")
    if annual_solution_cost_usd == 0:
        raise ValueError("При нулевой стоимости решения ROI не определён")
    if downtime_hours_after > downtime_hours_before:
        raise ValueError("В сценарии простой после внедрения не должен увеличиваться")
    if non_breach_leak_losses_after_usd > non_breach_leak_losses_before_usd:
        raise ValueError("В сценарии ущерб от дополнительных утечек не должен увеличиваться")

    prevented_incidents = ((incidents_probability_before - incidents_probability_after)
                           * incident_cost_usd)
    saved_downtime = ((downtime_hours_before - downtime_hours_after)
                      * cost_per_downtime_hour_usd)
    reduced_other_leaks = (non_breach_leak_losses_before_usd
                           - non_breach_leak_losses_after_usd)
    benefit = prevented_incidents + saved_downtime + reduced_other_leaks
    net_benefit = benefit - annual_solution_cost_usd

    return {
        "prevented_incident_losses_usd": round(prevented_incidents, 2),
        "saved_downtime_usd": round(saved_downtime, 2),
        "reduced_other_leak_losses_usd": round(reduced_other_leaks, 2),
        "annual_benefit_usd": round(benefit, 2),
        "annual_solution_cost_usd": annual_solution_cost_usd,
        "net_benefit_usd": round(net_benefit, 2),
        "roi_percent": round(net_benefit / annual_solution_cost_usd * 100, 2),
    }


if __name__ == "__main__":
    for key, value in calculate_roi().items():
        print(f"{key}: {value}")
