"""Мониторинг угроз по журналу Suricata и репутации IP.

Пример запуска: python threat_monitor.py --mode demo.
Учебный режим использует локальную HTTP-модель VirusTotal.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import matplotlib

#Выбор Agg до импорта pyplot позволяет сохранять PNG без GUI.
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import MaxNLocator  # noqa: E402
import pandas as pd  # noqa: E402
import requests  # noqa: E402

from demo_api import demo_api  # noqa: E402

BASE_DIR = Path(__file__).resolve().parent
VT_BASE_URL = "https://www.virustotal.com/api/v3"
INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
RISK_ORDER = {"low": 1, "medium": 2, "high": 3}


@dataclass
class Config:
    """Параметры анализа и ограничения запросов к API."""

    dns_threshold: int = 10
    dns_window_seconds: int = 60
    vt_threshold: int = 3
    api_limit: int = 4
    request_interval: float = 16.0
    timeout: float = 10.0


@dataclass
class Finding:
    """Одно срабатывание с IP, временем и доказательствами из журнала."""

    id: str
    source: str
    rule: str
    ip: str
    severity: str
    first_seen: str
    last_seen: str
    event_count: int
    description: str
    details: Dict[str, Any]


class ApiError(Exception):
    """Ошибка API с сообщением без ключей и заголовков запроса."""

    def __init__(self, message, code="api_error", status_code=None):
        super().__init__(message)
        self.code = code
        self.status_code = status_code


def utc_text(value: datetime) -> str:
    """Вернуть время в UTC в формате ISO 8601 с суффиксом Z."""

    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_timestamp(value: str) -> datetime:
    """Привести время EVE с явным часовым поясом к UTC.

    Поддерживаются суффикс Z и смещения +0300 или +03:00.
    """
    if not isinstance(value, str):
        raise ValueError("timestamp должен быть строкой")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Формат +0300 приводится к +03:00 для совместимости с Python 3.8.
    if len(text) >= 5 and text[-5] in "+-" and text[-4:].isdigit():
        text = text[:-2] + ":" + text[-2:]
    result = datetime.fromisoformat(text)
    if result.tzinfo is None:
        raise ValueError("timestamp должен содержать часовой пояс")
    return result.astimezone(timezone.utc)


def internal_ip(value: str) -> bool:
    """Проверить принадлежность IP частной сети RFC 1918 или IPv6 ULA."""

    address = ipaddress.ip_address(value)
    return any(
        address.version == net.version and address in net
        for net in INTERNAL_NETWORKS
    )


def observed_ip(event: Dict[str, Any]) -> str:
    """Выбрать внешний адрес для исходящего alert.

    При исходящем соединении индикатором служит внешний получатель.
    """
    if internal_ip(event["src_ip"]) and not internal_ip(event["dest_ip"]):
        return event["dest_ip"]
    return event["src_ip"]


def load_eve(path: Path) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Прочитать EVE JSON Lines и вернуть события с метаданными."""
    events = []
    errors = []
    total = 0
    ignored = 0
    # Поддерживаем BOM, который часто добавляют редакторы Windows.
    with path.open(encoding="utf-8-sig") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            total += 1
            try:
                item = json.loads(line)
                if not isinstance(item, dict):
                    raise ValueError("ожидался JSON-объект")
                if item.get("event_type") not in {"alert", "dns", "flow"}:
                    ignored += 1
                    continue
                # Номер строки позволяет связать срабатывание с исходным
                # журналом.
                event = {
                    "timestamp": parse_timestamp(item["timestamp"]),
                    "src_ip": str(ipaddress.ip_address(item["src_ip"])),
                    "dest_ip": str(ipaddress.ip_address(item["dest_ip"])),
                    "event_type": item["event_type"],
                    "line_number": line_number,
                }
                if event["event_type"] == "alert":
                    alert = item.get("alert")
                    if not isinstance(alert, dict):
                        raise ValueError("нет объекта alert")
                    severity = alert.get("severity")
                    if type(severity) is not int or severity not in (1, 2, 3):
                        raise ValueError(
                            "alert.severity должен быть 1, 2 или 3"
                        )
                    event["alert_severity"] = severity
                    event["signature"] = str(
                        alert.get("signature", "Unknown alert")
                    )
                if event["event_type"] == "dns":
                    dns = item.get("dns")
                    if not isinstance(dns, dict):
                        raise ValueError("нет объекта dns")
                    event["dns_type"] = dns.get("type", "unknown")
                    names = dns.get("queries", [])
                    if not isinstance(names, list):
                        raise ValueError("dns.queries должен быть массивом")
                    event["dns_names"] = [
                        str(query["rrname"])
                        for query in names
                        if isinstance(query, dict) and "rrname" in query
                    ]
                    if "rrname" in dns:
                        event["dns_names"].append(str(dns["rrname"]))
                events.append(event)
            except (ValueError, KeyError, TypeError) as error:
                # Счетчик учитывает все ошибки, а примеров в отчете не
                # более 20.
                errors.append(
                    {"line": line_number, "reason": type(error).__name__}
                )
    if total and not events and errors:
        raise ValueError(
            "В логе нет пригодных событий; проверьте формат EVE JSON"
        )
    metadata = {
        "name": "Suricata EVE JSON",
        "status": "partial" if errors else "ok",
        "file": path.name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "nonempty_lines": total,
        "valid_events": len(events),
        "ignored_events": ignored,
        "invalid_lines": len(errors),
        "invalid_line_examples": errors[:20],
        "event_types": dict(Counter(e["event_type"] for e in events)),
    }
    return events, metadata


def analyze_suricata(
    events: List[Dict[str, Any]], config: Config
) -> List[Finding]:
    """Сгруппировать alert и обнаружить всплески DNS-запросов.
    Пик запросов рассчитывается отдельно для каждого клиента."""

    findings = []
    alerts = [
        dict(e, observed_ip=observed_ip(e))
        for e in events
        if e["event_type"] == "alert" and e["alert_severity"] <= 2
    ]
    if alerts:
        frame = pd.DataFrame(alerts)
        groups = frame.groupby(
            ["observed_ip", "signature", "alert_severity"], sort=True
        )
        for (ip, signature, severity), group in groups:
            findings.append(
                Finding(
                    id="",
                    source="suricata",
                    rule="suricata_alert",
                    ip=ip,
                    severity="high" if severity == 1 else "medium",
                    first_seen=utc_text(group["timestamp"].min()),
                    last_seen=utc_text(group["timestamp"].max()),
                    event_count=len(group),
                    description="Срабатывание правила Suricata: " + signature,
                    details={
                        "signature": signature,
                        "suricata_severity": int(severity),
                        "log_lines": group["line_number"].tolist(),
                    },
                )
            )

    # Ответы DNS не должны увеличивать частоту запросов клиента.
    queries = [
        e
        for e in events
        if e["event_type"] == "dns" and e["dns_type"] in {"query", "request"}
    ]
    if not queries:
        return findings
    frame = pd.DataFrame(queries).sort_values("timestamp", kind="mergesort")
    # Запросы разных клиентов анализируются в отдельных временных окнах.
    for ip, group in frame.groupby("src_ip", sort=True):
        records = group.to_dict("records")
        left = 0
        best_start, best_end, peak = 0, 0, 0
        for right, record in enumerate(records):
            while (
                record["timestamp"] - records[left]["timestamp"]
            ).total_seconds() > (config.dns_window_seconds):
                left += 1
            # Сравнение выше строгое: событие ровно на границе окна
            # сохраняется.
            count = right - left + 1
            if count > peak:
                best_start, best_end, peak = left, right, count
        if peak >= config.dns_threshold:
            window = records[best_start: best_end + 1]
            names = sorted(
                {name for row in window for name in row["dns_names"]}
            )
            findings.append(
                Finding(
                    id="",
                    source="suricata",
                    rule="dns_rate",
                    ip=ip,
                    severity="high",
                    first_seen=utc_text(window[0]["timestamp"]),
                    last_seen=utc_text(window[-1]["timestamp"]),
                    event_count=peak,
                    description=(
                        "Частые DNS-запросы: {} за окно {} секунд"
                    ).format(peak, config.dns_window_seconds),
                    details={
                        "threshold": config.dns_threshold,
                        "window_seconds": config.dns_window_seconds,
                        "window_bounds": "inclusive",
                        "total_client_queries": len(records),
                        "unique_names_in_peak": len(names),
                        "sample_names": names[:5],
                        "log_lines": [row["line_number"] for row in window],
                    },
                )
            )
    return findings


class VirusTotalClient:
    """HTTP-клиент для настоящего сервиса и локальной модели API."""

    def __init__(
        self,
        base_url,
        api_key=None,
        interval=0.0,
        timeout=10.0,
        local_demo=False,
    ):
        self.base_url = base_url.rstrip("/")
        self.interval = interval
        self.timeout = timeout
        self.last_request = None
        self.session = requests.Session()
        if local_demo:
            # Локальный сервер не должен зависеть от системного прокси.
            self.session.trust_env = False
        if api_key:
            self.session.headers["x-apikey"] = api_key
        self.session.headers["Accept"] = "application/json"

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.session.close()

    def lookup(self, ip: str) -> Dict[str, Any]:
        """Получить и проверить статистику репутации IP.

        Ошибки сети, HTTP и схемы ответа преобразуются в ApiError.
        """

        ip = str(ipaddress.ip_address(ip))
        if self.last_request is not None:
            remaining = self.interval - (time.monotonic() - self.last_request)
            if remaining > 0:
                time.sleep(remaining)
        # Монотонные часы защищают интервал запросов от перевода
        # системных часов.
        self.last_request = time.monotonic()
        try:
            response = self.session.get(
                self.base_url + "/ip_addresses/" + ip,
                timeout=(min(5.0, self.timeout), self.timeout),
                allow_redirects=False,
            )
        except requests.RequestException:
            raise ApiError(
                "Ошибка соединения с API", "network_error"
            ) from None
        if response.status_code != 200:
            messages = {
                401: "API отклонил ключ доступа",
                403: "Нет доступа к API",
                404: "В API нет отчета для этого IP",
                429: "Достигнут лимит запросов API",
            }
            raise ApiError(
                messages.get(response.status_code, "API вернул ошибку HTTP"),
                "http_error",
                response.status_code,
            )
        try:
            payload = response.json()
            data = payload["data"]
            if data["type"] != "ip_address" or data["id"] != ip:
                raise ValueError("unexpected object")
            # Отсутствие статистики считается ошибкой, а не нулевым
            # риском.
            stats = data["attributes"]["last_analysis_stats"]
            if not isinstance(stats, dict):
                raise ValueError("missing stats")
            for name in ("malicious", "suspicious"):
                if type(stats.get(name)) is not int or stats[name] < 0:
                    raise ValueError("invalid stats")
            return {
                "ip": ip,
                "status": "ok",
                "http_status": 200,
                "checked_at": utc_text(datetime.now(timezone.utc)),
                "malicious": stats["malicious"],
                "suspicious": stats["suspicious"],
                "last_analysis_date": data["attributes"].get(
                    "last_analysis_date"
                ),
            }
        except (ValueError, KeyError, TypeError):
            raise ApiError(
                "Некорректный JSON или структура ответа API",
                "invalid_response",
            ) from None


def collect_api(events, client, config, mode, demo_ips=None):
    """Опросить уникальные адреса и явно указать непроверенные IP."""

    # Повторяющийся IP проверяется один раз, чтобы экономить квоту API.
    all_ips = sorted(
        {e[field] for e in events for field in ("src_ip", "dest_ip")}
    )
    if mode == "demo":
        candidates = [ip for ip in all_ips if ip in (demo_ips or set())]
    else:
        candidates = [
            ip
            for ip in all_ips
            if ipaddress.ip_address(ip).is_global
            and not ipaddress.ip_address(ip).is_multicast
        ]
    # Ограничение числа запросов не должно скрывать непроверенные
    # адреса.
    selected = candidates[: config.api_limit]
    unchecked = candidates[config.api_limit:]
    results = []
    for index, ip in enumerate(selected):
        try:
            result = client.lookup(ip)
        except ApiError as error:
            result = {
                "ip": ip,
                "status": error.code,
                "error": str(error),
                "http_status": error.status_code,
            }
            results.append(result)
            # При отказе доступа или исчерпании квоты дальнейший опрос
            # прекращается.
            if error.status_code in (401, 403, 429):
                unchecked.extend(selected[index + 1:])
                break
        else:
            results.append(result)
    successes = sum(row["status"] == "ok" for row in results)
    if not candidates:
        status = "no_candidates"
    elif successes == len(candidates):
        status = "ok"
    elif successes:
        status = "partial"
    else:
        status = "error"
    metadata = {
        "name": "VirusTotal API v3",
        "status": status,
        "data_origin": "synthetic_local_api" if mode == "demo" else "live_api",
        "candidate_ips": candidates,
        "excluded_nonpublic_or_unmodeled_ips": [
            ip for ip in all_ips if ip not in candidates
        ],
        "request_count": len(results),
        "successful_requests": successes,
        "unchecked_ips": sorted(unchecked),
        "selection_order": "IP text, ascending; unique IPs only",
        "results": results,
    }
    return results, metadata


def analyze_reputation(events, api_results, config):
    """Связать оценки API с IP из журнала и применить порог."""

    findings = []
    for result in api_results:
        if result["status"] != "ok":
            # Недоступная репутация не считается безопасной.
            continue
        malicious = result["malicious"]
        suspicious = result["suspicious"]
        if max(malicious, suspicious) < config.vt_threshold:
            continue
        ip = result["ip"]
        contacts = [e for e in events if ip in (e["src_ip"], e["dest_ip"])]
        if not contacts:
            continue
        findings.append(
            Finding(
                id="",
                source="virustotal",
                rule="ip_reputation",
                ip=ip,
                severity=(
                    "high" if malicious >= config.vt_threshold else "medium"
                ),
                first_seen=utc_text(min(e["timestamp"] for e in contacts)),
                last_seen=utc_text(max(e["timestamp"] for e in contacts)),
                event_count=len(contacts),
                description=(
                    "Репутационный признак: malicious={}, suspicious={}"
                ).format(malicious, suspicious),
                details={
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "threshold": config.vt_threshold,
                    "checked_at": result["checked_at"],
                    "last_analysis_date": result["last_analysis_date"],
                    "log_lines": [e["line_number"] for e in contacts],
                },
            )
        )
    return findings


def simulate_response(findings: List[Finding]) -> List[Dict[str, Any]]:
    """Сформировать одну реакцию для каждого IP по наибольшему риску.

    Результат выводится в консоль; блокировки только имитируются.
    """
    # Одна реакция объединяет все срабатывания по одному IP.
    groups = {}
    for finding in findings:
        groups.setdefault(finding.ip, []).append(finding)
    actions = []
    for ip, group in sorted(groups.items()):
        highest = max(group, key=lambda row: RISK_ORDER[row.severity]).severity
        block = highest == "high" and not internal_ip(ip)
        action = "simulate_block" if block else "notify_console"
        label = "ИМИТАЦИЯ БЛОКИРОВКИ" if block else "УВЕДОМЛЕНИЕ"
        message = "[{}] IP {}: {} срабатываний, риск {}".format(
            label, ip, len(group), highest
        )
        print(message)
        actions.append(
            {
                "ip": ip,
                "action": action,
                "simulated": True,
                "executed_on_firewall": False,
                "severity": highest,
                "finding_ids": [f.id for f in group],
                "message": message,
            }
        )
    return actions


def telegram_notification(actions, enabled=False, timeout=10.0):
    """Отправить сводку в Telegram при явном включении уведомлений.

    Без enabled=True функция не обращается к внешнему сервису.
    """
    if not enabled:
        return {"channel": "telegram", "status": "disabled"}
    if not actions:
        return {"channel": "telegram", "status": "skipped_no_findings"}
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        return {
            "channel": "telegram",
            "status": "error",
            "reason": "Задайте TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID",
        }
    # Ограничиваем сводку, чтобы уложиться в лимит длины сообщения.
    lines = ["Мониторинг ИБ. Реакции на угрозы имитированы."]
    lines.extend(action["message"] for action in actions[:20])
    if len(actions) > 20:
        lines.append("Остальные IP перечислены в локальном отчете.")
    try:
        with requests.Session() as session:
            response = session.post(
                "https://api.telegram.org/bot{}/sendMessage".format(token),
                json={"chat_id": chat_id, "text": "\n".join(lines)},
                timeout=(min(5.0, timeout), timeout),
                allow_redirects=False,
            )
        if (
            response.status_code != 200
            or response.json().get("ok") is not True
        ):
            return {
                "channel": "telegram",
                "status": "error",
                "reason": "Telegram не подтвердил отправку сообщения",
            }
    except (requests.RequestException, ValueError, AttributeError):
        # Текст исключения может содержать URL с токеном; не раскрываем
        # его.
        return {
            "channel": "telegram",
            "status": "error",
            "reason": "Ошибка соединения или ответа Telegram",
        }
    return {"channel": "telegram", "status": "sent"}


def save_chart(findings: List[Finding], path: Path, mode: str):
    """Сохранить топ IP по числу срабатываний в PNG.

    В графике учитываются правила, а не пакеты или оценки
    антивирусов.
    """
    plt.rcParams["font.family"] = "DejaVu Sans"
    fig, axis = plt.subplots(figsize=(10, 5.5))
    if findings:
        frame = pd.DataFrame([asdict(f) for f in findings])
        table = frame.groupby(["ip", "source"]).size().unstack(fill_value=0)
        table = table.reindex(columns=["suricata", "virustotal"], fill_value=0)
        table["total"] = table.sum(axis=1)
        table = (
            table.sort_index()
            .sort_values("total", ascending=False, kind="mergesort")
            .head(5)
        )
        positions = list(range(len(table)))
        axis.barh(
            positions, table["suricata"], label="Suricata", color="#2773a5"
        )
        label = "VirusTotal (учебный API)" if mode == "demo" else "VirusTotal"
        axis.barh(
            positions,
            table["virustotal"],
            left=table["suricata"],
            label=label,
            color="#ed9e44",
        )
        axis.set_yticks(positions)
        axis.set_yticklabels(table.index)
        axis.invert_yaxis()
        axis.set_xlim(0, max(1, table["total"].max()) + 0.6)
        for position, total in enumerate(table["total"]):
            axis.text(total + 0.07, position, str(int(total)), va="center")
        axis.legend(loc="lower right")
    else:
        axis.text(
            0.5,
            0.5,
            "Нет срабатываний по заданным правилам",
            transform=axis.transAxes,
            ha="center",
            va="center",
        )
        axis.set_yticks([])
    axis.xaxis.set_major_locator(MaxNLocator(integer=True))
    axis.set_xlabel("Количество срабатываний правил")
    axis.set_title("Топ-5 IP по числу признаков угроз", loc="left", pad=20)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    axis.set_axisbelow(True)
    axis.grid(axis="x", alpha=0.2)
    caption = (
        "Демонстрация: синтетические логи и локальная имитация API."
        if mode == "demo"
        else "Репутация получена через VirusTotal API."
    )
    fig.text(0.02, 0.025, caption + " Реакции имитированы.", fontsize=9)
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    fig.savefig(path, dpi=160, facecolor="white")
    plt.close(fig)


def write_results(
    events, findings, actions, sources, config, output, mode, notification=None
):
    """Сохранить отчеты, реакции и график в выбранной папке."""

    output.mkdir(parents=True, exist_ok=True)
    rows = [asdict(finding) for finding in findings]
    summary = {
        "events_analyzed": len(events),
        "findings_total": len(findings),
        "unique_flagged_ips": len({f.ip for f in findings}),
        "findings_by_source": dict(Counter(f.source for f in findings)),
        "findings_by_rule": dict(Counter(f.rule for f in findings)),
        "findings_by_severity": dict(Counter(f.severity for f in findings)),
        "actions_total": len(actions),
        "simulated_blocks": sum(
            a["action"] == "simulate_block" for a in actions
        ),
        "console_notifications": sum(
            a["action"] == "notify_console" for a in actions
        ),
    }
    notification = notification or {
        "channel": "telegram",
        "status": "disabled",
    }
    # Статус запуска учитывает доступность источников и результат
    # уведомления.
    complete = (
        all(s["status"] == "ok" for s in sources)
        and notification["status"] != "error"
    )
    report = {
        "project": "Автоматизированный мониторинг и реагирование на угрозы",
        "schema_version": "1.0",
        "generated_at": utc_text(datetime.now(timezone.utc)),
        "mode": mode,
        "monitor_status": "complete" if complete else "partial",
        "api_is_simulated": mode == "demo",
        "period_utc": {
            "start": (
                utc_text(min(e["timestamp"] for e in events))
                if events
                else None
            ),
            "end": (
                utc_text(max(e["timestamp"] for e in events))
                if events
                else None
            ),
        },
        "config": asdict(config),
        "sources": sources,
        "summary": summary,
        "findings": rows,
        "actions": actions,
        "notification": notification,
        "interpretation": [
            "Срабатывание правила является признаком, "
            "а не доказательством атаки.",
            "Нулевые оценки API не доказывают безопасность IP.",
            "Ошибки API и непроверенные IP перечислены в sources.",
            "event_count: число строк лога, связанных с одним срабатыванием.",
            "Разные правила могут ссылаться на одни и те же события.",
            "Реальные правила межсетевого экрана не изменялись.",
        ],
    }
    with (output / "report.json").open("w", encoding="utf-8") as handle:
        json.dump(
            report, handle, ensure_ascii=False, indent=2, allow_nan=False
        )
        handle.write("\n")
    # Явные столбцы сохраняют корректный CSV даже при пустом результате.
    columns = list(Finding.__dataclass_fields__)
    csv_rows = [
        dict(row, details=json.dumps(row["details"], ensure_ascii=False))
        for row in rows
    ]
    # BOM помогает Excel распознать кириллицу в CSV.
    pd.DataFrame(csv_rows, columns=columns).to_csv(
        output / "findings.csv", index=False, encoding="utf-8-sig"
    )
    with (output / "actions.jsonl").open("w", encoding="utf-8") as handle:
        for action in actions:
            handle.write(json.dumps(action, ensure_ascii=False) + "\n")
    save_chart(findings, output / "top_ips.png", mode)
    return report


def positive_int(value):
    """Проверить положительное целое значение аргумента CLI."""

    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("значение должно быть положительным")
    return number


def positive_float(value):
    """Проверить конечное положительное число для CLI."""

    number = float(value)
    if not 0 < number < float("inf"):
        raise argparse.ArgumentTypeError(
            "значение должно быть конечным и положительным"
        )
    return number


def build_parser():
    """Описать параметры консольного запуска."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("demo", "live"), default="demo")
    parser.add_argument("--log", type=Path, default=BASE_DIR / "eve.json")
    parser.add_argument("--output", type=Path, default=BASE_DIR)
    parser.add_argument("--dns-threshold", type=positive_int, default=10)
    parser.add_argument("--dns-window", type=positive_int, default=60)
    parser.add_argument("--vt-threshold", type=positive_int, default=3)
    parser.add_argument("--api-limit", type=positive_int, default=4)
    parser.add_argument(
        "--request-interval",
        type=positive_float,
        default=16.0,
        help="минимальный интервал запросов live API, секунд",
    )
    parser.add_argument("--timeout", type=positive_float, default=10.0)
    parser.add_argument(
        "--telegram",
        action="store_true",
        help="отправить сводку в Telegram; нужны переменные окружения",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Выполнить сбор, анализ, реакцию и сохранение результатов."""

    args = build_parser().parse_args(argv)
    config = Config(
        args.dns_threshold,
        args.dns_window,
        args.vt_threshold,
        args.api_limit,
        args.request_interval,
        args.timeout,
    )
    try:
        key = None
        if args.mode == "live":
            key = os.environ.get("VT_API_KEY", "").strip()
            if not key:
                raise ValueError(
                    "Задайте переменную окружения VT_API_KEY для live-режима"
                )
        events, log_metadata = load_eve(args.log)
        findings = analyze_suricata(events, config)
        if args.mode == "demo":
            fixture = BASE_DIR / "virustotal_demo.json"
            with fixture.open(encoding="utf-8") as handle:
                demo_ips = set(json.load(handle)["responses"])
            print(
                "DEMO: учебные логи; HTTP-запросы "
                "к локальной имитации VirusTotal."
            )
            with demo_api(fixture) as base_url:
                with VirusTotalClient(
                    base_url, timeout=config.timeout, local_demo=True
                ) as client:
                    results, api_metadata = collect_api(
                        events, client, config, "demo", demo_ips
                    )
        else:
            print(
                "LIVE: реальные запросы VirusTotal; "
                "реакция остается имитацией."
            )
            with VirusTotalClient(
                VT_BASE_URL, key, config.request_interval, config.timeout
            ) as client:
                results, api_metadata = collect_api(
                    events, client, config, "live"
                )
        findings.extend(analyze_reputation(events, results, config))
        findings.sort(key=lambda f: (f.ip, f.source, f.rule, f.first_seen))
        for number, finding in enumerate(findings, 1):
            finding.id = "F{:03d}".format(number)
        actions = simulate_response(findings)
        notification = telegram_notification(
            actions, args.telegram, config.timeout
        )
        report = write_results(
            events,
            findings,
            actions,
            [log_metadata, api_metadata],
            config,
            args.output,
            args.mode,
            notification,
        )
        print(
            "Событий: {}; срабатываний: {}; IP с признаками угроз: {}.".format(
                len(events),
                len(findings),
                report["summary"]["unique_flagged_ips"],
            )
        )
        print(
            "Отчет, CSV, журнал реакций и PNG сохранены в: "
            + str(args.output.resolve())
        )
        if report["monitor_status"] != "complete":
            print(
                "Проверка неполная. Причины: "
                "report.json -> sources / notification.",
                file=sys.stderr,
            )
            return 1
        return 0
    except (OSError, ValueError, KeyError) as error:
        print("Ошибка: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
