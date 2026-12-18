"""Мониторинг угроз с корреляцией, оценкой риска и журналированием.
Запуск: python threat_monitor_advanced.py --mode demo.
Настройки находятся в config_advanced.example.json или локальной
копии config_advanced.json; секреты читаются из .env.advanced"""

import argparse
import hashlib
import ipaddress
import json
import logging
import math
import os
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import matplotlib

# Выбор Agg до импорта pyplot позволяет сохранять PNG без GUI
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import MaxNLocator  # noqa: E402
import pandas as pd  # noqa: E402
import requests  # noqa: E402

from demo_api_advanced import demo_api  # noqa: E402

BASE_DIR = Path(__file__).resolve().parent
LEVEL_NAMES = {
    "low": "низкий",
    "medium": "средний",
    "high": "высокий",
    "critical": "критический",
}
LEVEL_COLORS = {
    "low": "#689577",
    "medium": "#d6aa40",
    "high": "#da7c3d",
    "critical": "#bb495c",
}
INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    )
)
SECRET_NAMES = ("VT_API_KEY", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID")


def utc_text(value):
    """Вернуть время в UTC в формате ISO 8601 с суффиксом Z"""

    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_timestamp(value):
    """Привести время EVE с явным часовым поясом к UTC
    Поддерживаются суффикс Z и смещения +0300 или +03:00"""

    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Формат +0300 приводится к +03:00 для совместимости с Python 3.8
    if len(text) >= 5 and text[-5] in "+-" and text[-4:].isdigit():
        text = text[:-2] + ":" + text[-2:]
    result = datetime.fromisoformat(text)
    if result.tzinfo is None:
        raise ValueError("timezone is required")
    return result.astimezone(timezone.utc)


def internal_ip(value):
    """Проверить принадлежность IP частной сети RFC 1918 или IPv6 ULA"""

    address = ipaddress.ip_address(value)
    return any(
        address.version == net.version and address in net
        for net in INTERNAL_NETWORKS
    )


def observed_ip(source, target):
    """Связать исходящий alert с внешним получателем соединения"""

    if internal_ip(source) and not internal_ip(target):
        return target
    return source


def positive_int(value):
    """Проверить положительное целое значение аргумента CLI"""

    result = int(value)
    if result <= 0:
        raise argparse.ArgumentTypeError("значение должно быть положительным")
    return result


def positive_float(value):
    """Проверить конечное положительное число для CLI"""

    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise argparse.ArgumentTypeError(
            "значение должно быть конечным и положительным"
        )
    return result


def build_parser():
    """Описать параметры консольного запуска"""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="путь к JSON-конфигурации")
    parser.add_argument("--mode", choices=("demo", "live"))
    parser.add_argument("--log", type=Path, help="путь к Suricata EVE JSON")
    parser.add_argument("--output", type=Path, help="папка результатов")
    parser.add_argument(
        "--format", choices=("json", "csv", "both"), help="формат отчета"
    )
    parser.add_argument("--dns-threshold", type=positive_int)
    parser.add_argument("--dns-window", type=positive_int)
    parser.add_argument("--vt-threshold", type=positive_int)
    parser.add_argument("--api-limit", type=positive_int)
    parser.add_argument("--timeout", type=positive_float)
    parser.add_argument("--request-interval", type=positive_float)
    parser.add_argument(
        "--ip", action="append", help="IP для API; можно повторять"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--telegram", action="store_true", default=None)
    group.add_argument("--no-telegram", dest="telegram", action="store_false")
    return parser


def validate_config(config):
    """Проверить типы, диапазоны и согласованность настроек"""

    def number(value, lower=0, upper=float("inf")):
        return (
            type(value) in (int, float)
            and math.isfinite(value)
            and lower <= value <= upper
        )

    try:
        for field in (
            "log_path",
            "demo_api_fixture",
            "output_dir",
            "log_file",
            "env_file",
        ):
            if not isinstance(config[field], str) or not config[field]:
                raise ValueError(field)
        if config["mode"] not in ("demo", "live"):
            raise ValueError("mode")
        if config["report_format"] not in ("json", "csv", "both"):
            raise ValueError("report_format")
        if config["log_level"] not in ("INFO", "DEBUG"):
            raise ValueError("log_level")
        for field in (
            "dns_threshold",
            "window_seconds",
            "vt_threshold",
            "api_limit",
            "telegram_max_lines",
        ):
            if type(config[field]) is not int or config[field] <= 0:
                raise ValueError(field)
        if config["telegram_max_lines"] > 20:
            raise ValueError("telegram_max_lines")
        for field in ("api_timeout_seconds", "api_request_interval_seconds"):
            if not number(config[field], lower=0.001):
                raise ValueError(field)
        if not isinstance(config["telegram_enabled"], bool):
            raise ValueError("telegram_enabled")
        if not isinstance(config["api_ips"], list):
            raise ValueError("api_ips")
        for ip in config["api_ips"]:
            ipaddress.ip_address(ip)
        if not isinstance(config["virustotal_base_url"], str):
            raise ValueError("virustotal_base_url")
        if not config["virustotal_base_url"].startswith("https://"):
            raise ValueError("virustotal_base_url")
        risk = config["risk"]
        weights = risk["weights"]
        if set(weights) != {"virustotal", "frequency", "indicator"}:
            raise ValueError("risk.weights")
        if not all(number(value, 0, 100) for value in weights.values()):
            raise ValueError("risk.weights")
        if not math.isclose(sum(weights.values()), 100):
            raise ValueError("risk.weights must sum to 100")
        for name in ("vt_normalization", "frequency_normalization"):
            if not number(risk[name], lower=0.001):
                raise ValueError("risk." + name)
        if not number(risk["suspicious_multiplier"], 0, 1):
            raise ValueError("risk.suspicious_multiplier")
        if not number(risk["dns_indicator_factor"], 0, 1):
            raise ValueError("risk.dns_indicator_factor")
        if set(risk["alert_factors"]) != {"1", "2", "3"}:
            raise ValueError("risk.alert_factors")
        if not all(
            number(value, 0, 1) for value in risk["alert_factors"].values()
        ):
            raise ValueError("risk.alert_factors")
        limits = risk["thresholds"]
        if not all(
            number(limits[key], 0, 100)
            for key in ("medium", "high", "critical")
        ):
            raise ValueError("risk.thresholds")
        if (
            not 0
            < limits["medium"]
            < limits["high"]
            < limits["critical"]
            <= 100
        ):
            raise ValueError("risk.thresholds order")
    except (KeyError, TypeError, AttributeError, ValueError):
        raise ValueError(
            "Некорректная конфигурация; "
            "сравните с config_advanced.example.json"
        ) from None


def load_config(args):
    """Прочитать JSON и применить явно заданные CLI-параметры
    Относительные пути JSON отсчитываются от файла конфигурации"""

    path = args.config
    if path is None:
        local = BASE_DIR / "config_advanced.json"
        path = (
            local
            if local.is_file()
            else BASE_DIR / "config_advanced.example.json"
        )
    path = path.resolve()
    try:
        config = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        raise ValueError("Не удалось прочитать JSON-конфигурацию") from None
    if not isinstance(config, dict):
        raise ValueError("Конфигурация должна содержать JSON-объект")
    # Значения None означают, что пользователь не задавал параметр в CLI
    overrides = {
        "mode": args.mode,
        "report_format": args.format,
        "dns_threshold": args.dns_threshold,
        "window_seconds": args.dns_window,
        "vt_threshold": args.vt_threshold,
        "api_limit": args.api_limit,
        "api_timeout_seconds": args.timeout,
        "api_request_interval_seconds": args.request_interval,
        "telegram_enabled": args.telegram,
        "api_ips": args.ip,
    }
    for key, value in overrides.items():
        if value is not None:
            config[key] = value
    validate_config(config)
    for key in (
        "log_path",
        "demo_api_fixture",
        "output_dir",
        "log_file",
        "env_file",
    ):
        value = Path(config[key])
        config[key] = str(
            value if value.is_absolute() else path.parent / value
        )
    # Явные CLI-пути отсчитываются от текущей папки терминала
    if args.log is not None:
        config["log_path"] = str(args.log.resolve())
    if args.output is not None:
        config["output_dir"] = str(args.output.resolve())
    log_name = Path(config["log_file"]).name
    config["log_file"] = str(Path(config["output_dir"]) / log_name)
    return config


class ConsoleFilter(logging.Filter):
    """Скрыть в консоли записи, предназначенные только для файла"""

    def filter(self, record):
        return not getattr(record, "file_only", False)


def configure_logger(config):
    """Создать обработчики консоли и UTF-8-журнала с временем UTC"""

    logger = logging.getLogger("threat_monitor")
    close_logger(logger)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    formatter = logging.Formatter(
        "%(asctime)sZ %(levelname)s %(message)s", datefmt="%Y-%m-%dT%H:%M:%S"
    )
    # Метка Z в журнале соответствует UTC, а не локальному времени машины
    formatter.converter = time.gmtime
    file_handler = logging.FileHandler(config["log_file"], encoding="utf-8")
    file_handler.setLevel(getattr(logging, config["log_level"]))
    file_handler.setFormatter(formatter)
    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.INFO)
    console.setFormatter(formatter)
    console.addFilter(ConsoleFilter())
    logger.addHandler(file_handler)
    logger.addHandler(console)
    return logger


def close_logger(logger):
    """Закрыть обработчики перед следующим запуском в том же процессе"""

    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)


def load_secrets(path, logger):
    """Прочитать секреты из .env.advanced и окружения
    Значения окружения имеют приоритет над значениями файла"""
    secrets = {}
    try:
        if path.is_file():
            lines = path.read_text(encoding="utf-8-sig").splitlines()
            for line_number, line in enumerate(lines, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    logger.warning(
                        "Пропущена некорректная строка .env.advanced: %s",
                        line_number,
                    )
                    continue
                name, value = line.split("=", 1)
                name, value = name.strip(), value.strip()
                if name in SECRET_NAMES:
                    if (
                        len(value) >= 2
                        and value[0] == value[-1]
                        and value[0] in "\"'"
                    ):
                        value = value[1:-1]
                    secrets[name] = value
    except (OSError, ValueError):
        logger.warning(
            "Файл .env.advanced недоступен; используются переменные окружения"
        )
    for name in SECRET_NAMES:
        if name in os.environ:
            secrets[name] = os.environ[name].strip()
    return secrets


def load_eve(path, logger):
    """Загрузить доступные события и зарегистрировать ошибки источника"""
    metadata = {
        "name": "Suricata",
        "status": "unavailable",
        "file": path.name,
        "valid_events": 0,
        "invalid_lines": 0,
        "ignored_events": 0,
        "issues": [],
        "sha256": None,
    }
    try:
        # Хеш и номера строк сохраняют связь результата с исходными данными.
        raw = path.read_bytes()
        metadata["sha256"] = hashlib.sha256(raw).hexdigest()
        lines = raw.decode("utf-8-sig").splitlines()
    except FileNotFoundError:
        logger.error("Файл логов не найден; продолжается работа с API")
        metadata["issues"].append("log_file_not_found")
        return [], metadata
    except (OSError, UnicodeError):
        logger.error("Файл логов недоступен или имеет неверную кодировку")
        metadata["issues"].append("log_file_unreadable")
        return [], metadata
    events = []
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError("not an object")
            kind = item.get("event_type")
            if kind not in {"alert", "dns", "flow"}:
                metadata["ignored_events"] += 1
                continue
            source = str(ipaddress.ip_address(item["src_ip"]))
            target = str(ipaddress.ip_address(item["dest_ip"]))
            event = {
                "timestamp": parse_timestamp(item["timestamp"]),
                "src_ip": source,
                "dest_ip": target,
                "event_type": kind,
                "line_number": line_number,
                "entity_ip": None,
                "alert_severity": None,
                "signature": None,
                "dns_type": None,
                "dns_names": [],
            }
            if kind == "alert":
                alert = item["alert"]
                severity = alert["severity"]
                if type(severity) is not int or severity not in (1, 2, 3):
                    raise ValueError("invalid alert severity")
                event.update(
                    entity_ip=observed_ip(source, target),
                    alert_severity=severity,
                    signature=str(alert.get("signature", "Unknown alert")),
                )
            elif kind == "flow":
                event["entity_ip"] = observed_ip(source, target)
            else:
                dns = item["dns"]
                if not isinstance(dns, dict):
                    raise ValueError("invalid DNS object")
                event["dns_type"] = dns.get("type", "unknown")
                queries = dns.get("queries", [])
                if not isinstance(queries, list):
                    raise ValueError("invalid queries array")
                names = [
                    str(q["rrname"])
                    for q in queries
                    if isinstance(q, dict) and "rrname" in q
                ]
                if "rrname" in dns:
                    names.append(str(dns["rrname"]))
                event["dns_names"] = names
                if event["dns_type"] in {"query", "request"}:
                    event["entity_ip"] = source
            events.append(event)
        except (ValueError, KeyError, TypeError, AttributeError):
            metadata["invalid_lines"] += 1
            # Диагностика ограничена по объему, но счетчик учитывает все ошибки
            if metadata["invalid_lines"] <= 20:
                logger.warning(
                    "Пропущена поврежденная строка EVE: %s", line_number
                )
    metadata["valid_events"] = len(events)
    metadata["event_types"] = dict(Counter(e["event_type"] for e in events))
    if events:
        metadata["status"] = "partial" if metadata["invalid_lines"] else "ok"
    else:
        metadata["issues"].append("no_usable_events")
    if metadata["invalid_lines"]:
        metadata["issues"].append("malformed_log_lines")
    logger.info(
        "Suricata: пригодных событий %s; поврежденных строк %s",
        len(events),
        metadata["invalid_lines"],
    )
    return events, metadata


def peak_window(records, seconds):
    
    """Найти максимальное число событий в замкнутом скользящем окне
    Обе временные границы включаются; исходные записи не изменяются"""
    
    if not records:
        return {"count": 0, "lines": [], "start": None, "end": None}
    records = sorted(records, key=lambda row: row["timestamp"])
    left = 0
    start, end, maximum = 0, 0, 0
    for right, record in enumerate(records):
        # Строгое сравнение включает обе временные границы в окно
        while (
            record["timestamp"] - records[left]["timestamp"]
        ).total_seconds() > seconds:
            left += 1
        if right - left + 1 > maximum:
            start, end, maximum = left, right, right - left + 1
    window = records[start: end + 1]
    return {
        "count": maximum,
        "lines": [row["line_number"] for row in window],
        "start": utc_text(window[0]["timestamp"]),
        "end": utc_text(window[-1]["timestamp"]),
    }


def summarize_logs(events, config):
    """Собрать по каждому IP частоты, alert и номера строк журнала."""

    # У DNS-ответов нет entity_ip: они не удваивают частоту клиента
    attributed = [event for event in events if event["entity_ip"] is not None]
    if not attributed:
        return {}
    frame = pd.DataFrame(attributed).sort_values("timestamp", kind="mergesort")
    summaries = {}
    for ip, group in frame.groupby("entity_ip", sort=True):
        records = group.to_dict("records")
        alerts = [row for row in records if row["event_type"] == "alert"]
        queries = [row for row in records if row["event_type"] == "dns"]
        severity = (
            min(int(row["alert_severity"]) for row in alerts)
            if alerts
            else None
        )
        summaries[ip] = {
            "ip": ip,
            "event_count": len(records),
            "first_seen": utc_text(records[0]["timestamp"]),
            "last_seen": utc_text(records[-1]["timestamp"]),
            "frequency_peak": peak_window(records, config["window_seconds"]),
            "dns_peak": peak_window(queries, config["window_seconds"]),
            "dns_queries_total": len(queries),
            "alert_severity": severity,
            "alert_count": len(alerts),
            "signatures": sorted({row["signature"] for row in alerts}),
            "log_lines": [int(row["line_number"]) for row in records],
        }
    return summaries


class ApiError(Exception):
    """Ошибка API с сообщением без ключей и заголовков запроса"""

    def __init__(self, message, code="api_error", status_code=None):
        super().__init__(message)
        self.code = code
        self.status_code = status_code


class VirusTotalClient:
    """HTTP-клиент для настоящего сервиса и локальной модели API"""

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
            # Локальный сервер не должен зависеть от системного прокси
            self.session.trust_env = False
        if api_key:
            self.session.headers["x-apikey"] = api_key
        self.session.headers["Accept"] = "application/json"

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.session.close()

    def lookup(self, ip):
        """Получить и проверить статистику репутации IP.
        Ошибки сети, HTTP и схемы ответа преобразуются в ApiError"""

        ip = str(ipaddress.ip_address(ip))
        if self.last_request is not None:
            delay = self.interval - (time.monotonic() - self.last_request)
            if delay > 0:
                time.sleep(delay)
                
        # Монотонные часы защищают интервал запросов от перевода 
        # системных часов
        
        self.last_request = time.monotonic()
        try:
            response = self.session.get(
                self.base_url + "/ip_addresses/" + ip,
                timeout=(min(5.0, self.timeout), self.timeout),
                allow_redirects=False,
            )
        except requests.Timeout:
            raise ApiError("Превышено время ожидания API", "timeout") from None
        except requests.RequestException:
            raise ApiError("API недоступен", "network_error") from None
        if response.status_code != 200:
            raise ApiError(
                "Ошибка HTTP API: {}".format(response.status_code),
                "http_error",
                response.status_code,
            )
        try:
            data = response.json()["data"]
            if data["id"] != ip or data["type"] != "ip_address":
                raise ValueError("unexpected object")
                
            # Отсутствие статистики считается ошибкой, а не нулевым риском
            
            stats = data["attributes"]["last_analysis_stats"]
            if not isinstance(stats, dict):
                raise ValueError("invalid stats")
            for field in ("malicious", "suspicious"):
                if type(stats.get(field)) is not int or stats[field] < 0:
                    raise ValueError("invalid count")
            return {
                "ip": ip,
                "status": "ok",
                "http_status": 200,
                "malicious": stats["malicious"],
                "suspicious": stats["suspicious"],
                "checked_at": utc_text(datetime.now(timezone.utc)),
                "last_analysis_date": data["attributes"].get(
                    "last_analysis_date"
                ),
            }
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ApiError(
                "Некорректная структура JSON от API", "invalid_response"
            ) from None


def query_ips(client, candidates, config, metadata, logger):
    
    """Опросить адреса с учетом лимита и прекращения запросов при 429"""

    selected = candidates[: config["api_limit"]]
    metadata["unchecked_ips"] = candidates[config["api_limit"]:]
    results = []
    for index, ip in enumerate(selected):
        try:
            results.append(client.lookup(ip))
        except ApiError as error:
            results.append(
                {
                    "ip": ip,
                    "status": error.code,
                    "http_status": error.status_code,
                    "error": str(error),
                }
            )
            logger.warning("VirusTotal: IP %s; %s", ip, error)
            
            # Повторный опрос после отказа доступа или 429 только 
            # расходует квоту
            
            if error.status_code in (401, 403, 429):
                metadata["unchecked_ips"].extend(selected[index + 1:])
                break
    successes = sum(row["status"] == "ok" for row in results)
    metadata.update(
        results=results,
        request_count=len(results),
        successful_requests=successes,
    )
    if successes and successes == len(candidates):
        metadata["status"] = "ok"
    elif successes:
        metadata["status"] = "partial"
    else:
        metadata["status"] = "unavailable"
    return results, metadata


def collect_api(events, config, secrets, logger):
    """Объединить IP журналов и конфигурации для запроса репутации"""

    all_ips = {str(ipaddress.ip_address(ip)) for ip in config["api_ips"]}
    
    # IP из конфигурации позволяют работать с API даже без файла журналов
    all_ips.update(
        event[key] for event in events for key in ("src_ip", "dest_ip")
    )
    metadata = {
        "name": "VirusTotal",
        "status": "unavailable",
        "data_origin": (
            "synthetic_local_api" if config["mode"] == "demo" else "live_api"
        ),
        "request_count": 0,
        "successful_requests": 0,
        "candidate_ips": [],
        "unchecked_ips": [],
        "results": [],
        "issues": [],
    }
    if config["mode"] == "demo":
        fixture_path = Path(config["demo_api_fixture"])
        try:
            fixture = json.loads(fixture_path.read_text(encoding="utf-8-sig"))
            allowed = set(fixture["responses"])
            candidates = sorted(ip for ip in all_ips if ip in allowed)
            metadata["candidate_ips"] = candidates
            if not candidates:
                metadata["issues"].append("no_candidate_ips")
                return [], metadata
            with demo_api(fixture_path) as base_url:
                with VirusTotalClient(
                    base_url,
                    timeout=config["api_timeout_seconds"],
                    local_demo=True,
                ) as client:
                    return query_ips(
                        client, candidates, config, metadata, logger
                    )
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            logger.error("Учебный API недоступен; продолжается анализ логов")
            metadata["issues"].append("demo_api_unavailable")
            return [], metadata
    candidates = sorted(
        ip
        for ip in all_ips
        if ipaddress.ip_address(ip).is_global
        and not ipaddress.ip_address(ip).is_multicast
    )
    metadata["candidate_ips"] = candidates
    if not candidates:
        logger.warning("Нет публичных IP для настоящего API")
        metadata["issues"].append("no_candidate_ips")
        return [], metadata
        
    # При отсутствии ключа анализ логов продолжается независимо от API
    
    key = secrets.get("VT_API_KEY", "")
    if not key:
        logger.error("Не задан VT_API_KEY; продолжается анализ логов")
        metadata["issues"].append("missing_api_key")
        metadata["unchecked_ips"] = candidates
        return [], metadata
    with VirusTotalClient(
        config["virustotal_base_url"],
        key,
        config["api_request_interval_seconds"],
        config["api_timeout_seconds"],
    ) as client:
        return query_ips(client, candidates, config, metadata, logger)


def classify_risk(score, thresholds):
    
    """Определить уровень по границам, начиная с критического"""

    for name in ("critical", "high", "medium"):
        if score >= thresholds[name]:
            return name
    return "low"


def calculate_risk(log_summary, reputation, config, ip):
    
    """Рассчитать взвешенную оценку по доступным факторам.
    Недоступные значения сохраняются как None. Пропущенные применимые
    факторы отмечают оценку как нижнюю границу известного риска"""
    
    model = config["risk"]
    vt_ok = reputation is not None and reputation["status"] == "ok"
    vt_applicable = not internal_ip(ip)
    vt_value = None
    if vt_ok:
        vt_value = min(
            1.0,
            (
                reputation["malicious"]
                + model["suspicious_multiplier"] * reputation["suspicious"]
            )
            / model["vt_normalization"],
        )
    frequency = None
    indicator = None
    if log_summary is not None:
        frequency = min(
            1.0,
            log_summary["frequency_peak"]["count"]
            / model["frequency_normalization"],
        )
        severity = log_summary["alert_severity"]
        indicator = (
            model["alert_factors"][str(severity)]
            if severity is not None
            else 0.0
        )
        if log_summary["dns_peak"]["count"] >= config["dns_threshold"]:
            indicator = max(indicator, model["dns_indicator_factor"])
    # None сохраняет различие между отсутствующим и нулевым фактором
    values = {
        "virustotal": vt_value,
        "frequency": frequency,
        "indicator": indicator,
    }
    factors = {}
    for name, value in values.items():
        factors[name] = {
            "value": round(value, 6) if value is not None else None,
            "available": value is not None,
            "applicable": vt_applicable if name == "virustotal" else True,
            "weight": model["weights"][name],
            "contribution": round(
                (value if value is not None else 0.0) * model["weights"][name],
                6,
            ),
        }
    score = round(
        min(100.0, sum(factor["contribution"] for factor in factors.values())),
        2,
    )
    level = classify_risk(score, model["thresholds"])
    # Неприменимая внешняя репутация частного IP не считается ошибкой
    missing = [
        name
        for name, factor in factors.items()
        if factor["applicable"] and not factor["available"]
    ]
    return {
        "risk_score": score,
        "risk_level": LEVEL_NAMES[level],
        "risk_level_key": level,
        "risk_factors": factors,
        "risk_is_lower_bound": bool(missing),
        "missing_factors": missing,
    }


def correlate_threats(log_summaries, api_results, config):
    
    """Объединить свидетельства в одну угрозу для канонического IP"""
    
    # Общий ключ IP связывает события журнала и ответ о репутации
    
    reputation_map = {row["ip"]: row for row in api_results}
    threats = []
    for ip in sorted(set(log_summaries) | set(reputation_map)):
        local = log_summaries.get(ip)
        reputation = reputation_map.get(ip)
        signals = []
        if local:
            if local["alert_count"]:
                signals.append("suricata_alert")
            if local["dns_peak"]["count"] >= config["dns_threshold"]:
                signals.append("dns_rate")
        vt_ok = reputation is not None and reputation["status"] == "ok"
        if vt_ok and max(
            reputation["malicious"], reputation["suspicious"]
        ) >= (config["vt_threshold"]):
            signals.append("ip_reputation")
            
        # Сам факт соединения без признаков угрозы не создает запись риска
        
        if not signals:
            continue
        sources = (["suricata"] if local else []) + (
            ["virustotal"] if vt_ok else []
        )
        threat = {
            "id": "T{:03d}".format(len(threats) + 1),
            "ip": ip,
            "correlation_key": "ip",
            "sources": sources,
            "signals": signals,
            "first_seen": local["first_seen"] if local else None,
            "last_seen": local["last_seen"] if local else None,
            "event_count": local["event_count"] if local else 0,
            "log_evidence": local,
            "api_evidence": reputation,
        }
        threat.update(calculate_risk(local, reputation, config, ip))
        threats.append(threat)
    return threats


def respond(threats, logger):
    
    """Выбрать реакцию: журнал, проверку, уведомление или блокировку.
    Блокировка имитируется, а низкий риск попадает только в журнал"""

    actions = []
    for threat in threats:
        ip, level = threat["ip"], threat["risk_level_key"]
        text = "IP {}: риск {} ({:.2f}/100)".format(
            ip, threat["risk_level"], threat["risk_score"]
        )
        if level == "critical":
            decisions = ["simulate_block", "notify_console"]
            logger.critical("ИМИТАЦИЯ БЛОКИРОВКИ: %s", text)
            logger.warning("УВЕДОМЛЕНИЕ: %s", text)
        elif level == "high":
            decisions = ["notify_console"]
            logger.warning("УВЕДОМЛЕНИЕ: %s", text)
            
        # Средний уровень направляется аналитику, а низкий остается в журнале
        
        elif level == "medium":
            decisions = ["log", "queue_review"]
            logger.info("НА РУЧНУЮ ПРОВЕРКУ: %s", text)
        else:
            decisions = ["log"]
            logger.info("ЗАПИСЬ В ЖУРНАЛ: %s", text, extra={"file_only": True})
        threat["response"] = decisions
        actions.append(
            {
                "threat_id": threat["id"],
                "ip": ip,
                "risk_score": threat["risk_score"],
                "risk_level": threat["risk_level"],
                "actions": decisions,
                "executed_on_firewall": False,
                "block_is_simulated": "simulate_block" in decisions,
            }
        )
    return actions


def notify_telegram(threats, config, secrets, logger):
    
    """Отправить одну сводку для высоких и критических рисков"""

    if not config["telegram_enabled"]:
        return {"channel": "telegram", "status": "disabled"}
        
    # Во внешнюю сводку включаются только высокие и критические риски
    
    selected = [
        row for row in threats if row["risk_level_key"] in {"critical", "high"}
    ]
    if not selected:
        return {"channel": "telegram", "status": "skipped_no_high_risks"}
    token = secrets.get("TELEGRAM_BOT_TOKEN")
    chat_id = secrets.get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        logger.warning(
            "Telegram не настроен; уведомления сохранены в консоли и журнале"
        )
        return {
            "channel": "telegram",
            "status": "error",
            "reason": "missing_credentials",
        }
    text = ["Мониторинг ИБ. Блокировки имитированы."]
    text.extend(
        "{}: {} ({:.2f}/100)".format(
            row["ip"], row["risk_level"], row["risk_score"]
        )
        for row in selected[: config["telegram_max_lines"]]
    )
    try:
        with requests.Session() as session:
            response = session.post(
                "https://api.telegram.org/bot{}/sendMessage".format(token),
                json={"chat_id": chat_id, "text": "\n".join(text)},
                timeout=(5.0, config["api_timeout_seconds"]),
                allow_redirects=False,
            )
        if (
            response.status_code != 200
            or response.json().get("ok") is not True
        ):
            raise ValueError("unsuccessful notification")
    except (requests.RequestException, ValueError, AttributeError):
        logger.warning(
            "Telegram недоступен; работа продолжается без внешнего уведомления"
        )
        return {
            "channel": "telegram",
            "status": "error",
            "reason": "notification_failed",
        }
    return {
        "channel": "telegram",
        "status": "sent",
        "threat_count": len(selected),
    }


def create_charts(threats, output, mode, run_status):
    
    """Сохранить топ IP и распределение числа угроз по уровням риска"""

    plt.rcParams["font.family"] = "DejaVu Sans"
    origin = (
        "Учебные данные и локальная имитация API"
        if mode == "demo"
        else "Режим live: результаты доступных источников"
    )
    caption = origin + (
        " Проверка неполная." if run_status != "complete" else ""
    )
    fig, axis = plt.subplots(figsize=(10, 5.5))
    if threats:
        frame = (
            pd.DataFrame(threats)
            .sort_values(["risk_score", "ip"], ascending=[False, True])
            .head(5)
        )
        positions = list(range(len(frame)))
        axis.barh(
            positions,
            frame["risk_score"],
            color=[LEVEL_COLORS[key] for key in frame["risk_level_key"]],
        )
        axis.set_yticks(positions)
        axis.set_yticklabels(frame["ip"])
        axis.invert_yaxis()
        for position, row in enumerate(frame.to_dict("records")):
            axis.text(
                row["risk_score"] + 1,
                position,
                "{:.2f}".format(row["risk_score"]),
                va="center",
            )
    else:
        axis.text(
            0.5,
            0.5,
            "Нет выявленных угроз; см. состояние источников в отчете",
            ha="center",
            va="center",
            transform=axis.transAxes,
            wrap=True,
        )
        axis.set_yticks([])
    axis.set_xlim(0, 110)
    axis.set_xticks([0, 25, 50, 75, 100])
    axis.set_xlabel("Итоговая оценка риска, 0–100")
    axis.set_title("Топ-5 IP по оценке риска", loc="left", pad=15)
    axis.grid(axis="x", alpha=0.2)
    axis.set_axisbelow(True)
    axis.spines["right"].set_visible(False)
    axis.spines["top"].set_visible(False)
    fig.text(0.02, 0.02, caption, fontsize=9)
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    fig.savefig(output / "top_ips_advanced.png", dpi=160, facecolor="white")
    plt.close(fig)

    # После корреляции один IP соответствует одной угрозе на диаграмме
    
    counts = Counter(row["risk_level_key"] for row in threats)
    keys = list(LEVEL_NAMES)
    fig, axis = plt.subplots(figsize=(9, 5.5))
    bars = axis.bar(
        [LEVEL_NAMES[key].capitalize() for key in keys],
        [counts[key] for key in keys],
        color=[LEVEL_COLORS[key] for key in keys],
        width=0.6,
    )
    for bar, key in zip(bars, keys):
        axis.text(
            bar.get_x() + bar.get_width() / 2,
            counts[key] + 0.03,
            str(counts[key]),
            ha="center",
            va="bottom",
        )
    axis.set_ylim(
        0, max(1, max((counts[key] for key in keys), default=0)) + 0.5
    )
    axis.yaxis.set_major_locator(MaxNLocator(integer=True))
    axis.set_ylabel("Количество угроз после корреляции по IP")
    axis.set_title("Распределение угроз по уровням риска", loc="left", pad=15)
    axis.spines["right"].set_visible(False)
    axis.spines["top"].set_visible(False)
    axis.grid(axis="y", alpha=0.2)
    axis.set_axisbelow(True)
    fig.text(0.02, 0.02, caption, fontsize=9)
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    fig.savefig(
        output / "risk_levels_advanced.png", dpi=160, facecolor="white"
    )
    plt.close(fig)


def write_report(
    events, threats, actions, sources, notification, config, logger
):
    """Сохранить факторы риска, состояния источников, реакции и графики"""

    output = Path(config["output_dir"])
    complete = all(source["status"] == "ok" for source in sources)
    complete = complete and notification["status"] != "error"
    status = "complete" if complete else "partial"
    counts = Counter(threat["risk_level_key"] for threat in threats)
    report = {
        "project": "Автоматизированный мониторинг и реагирование на угрозы",
        "schema_version": "2.0",
        "advanced_blocks": ["A", "B"],
        "generated_at": utc_text(datetime.now(timezone.utc)),
        "mode": config["mode"],
        "run_status": status,
        "api_is_simulated": config["mode"] == "demo",
        "sources": sources,
        "correlation_key": "ip",
        "risk_model": config["risk"],
        "analysis_settings": {
            key: config[key]
            for key in (
                "dns_threshold",
                "window_seconds",
                "vt_threshold",
                "api_limit",
            )
        },
        "summary": {
            "events_analyzed": len(events),
            "threats_total": len(threats),
            "threats_by_risk_level": {key: counts[key] for key in LEVEL_NAMES},
            "correlated_with_both_sources": sum(
                len(row["sources"]) == 2 for row in threats
            ),
            "simulated_blocks": sum(
                "simulate_block" in row["actions"] for row in actions
            ),
            "console_notifications": sum(
                "notify_console" in row["actions"] for row in actions
            ),
        },
        "threats": threats,
        "actions": actions,
        "notification": notification,
        "interpretation": [
            "Одна угроза соответствует одному IP после корреляции источников",
            "Отсутствующее значение фактора записано как null, "
            "а не безопасный результат",
            "Недоступный фактор не добавляет баллы; "
            "risk_is_lower_bound отмечает неполноту",
            "Для внутренних IP внешняя репутация не применима; "
            "учитываются два лог-фактора",
            "Risk score — учебная формула, а не CVSS и не вероятность атаки",
            "Признаки требуют проверки аналитиком "
            "Реальных блокировок не выполнялось",
        ],
    }
    if config["report_format"] in {"json", "both"}:
        with (output / "report_advanced.json").open(
            "w", encoding="utf-8"
        ) as handle:
            json.dump(
                report, handle, ensure_ascii=False, indent=2, allow_nan=False
            )
            handle.write("\n")
    if config["report_format"] in {"csv", "both"}:
        columns = [
            "id",
            "ip",
            "risk_score",
            "risk_level",
            "risk_level_key",
            "risk_is_lower_bound",
            "event_count",
            "first_seen",
            "last_seen",
            "sources",
            "signals",
            "response",
            "risk_factors",
        ]
        rows = []
        for threat in threats:
            row = {key: threat[key] for key in columns}
            for key in ("sources", "signals", "response", "risk_factors"):
                row[key] = json.dumps(row[key], ensure_ascii=False)
            rows.append(row)
        # Фиксированные столбцы делают читаемым даже пустой CSV-отчет
        pd.DataFrame(rows, columns=columns).to_csv(
            output / "findings_advanced.csv", index=False, encoding="utf-8-sig"
        )
    with (output / "actions_advanced.jsonl").open(
        "w", encoding="utf-8"
    ) as handle:
        for action in actions:
            handle.write(json.dumps(action, ensure_ascii=False) + "\n")
    create_charts(threats, output, config["mode"], status)
    logger.info(
        "Отчет и два PNG сохранены; угроз %s; состояние %s",
        len(threats),
        status,
    )
    return report


def main(argv=None):
    """Выполнить анализ с сохранением результатов доступных источников"""

    args = build_parser().parse_args(argv)
    logger = None
    try:
        config = load_config(args)
        Path(config["output_dir"]).mkdir(parents=True, exist_ok=True)
        logger = configure_logger(config)
        logger.info("Начало анализа; режим %s", config["mode"])
        secrets = load_secrets(Path(config["env_file"]), logger)
        events, log_metadata = load_eve(Path(config["log_path"]), logger)
        summaries = summarize_logs(events, config)
        results, api_metadata = collect_api(events, config, secrets, logger)
        logger.info(
            "API: успешных ответов %s из %s запросов",
            api_metadata["successful_requests"],
            api_metadata["request_count"],
        )
        threats = correlate_threats(summaries, results, config)
        actions = respond(threats, logger)
        notification = notify_telegram(threats, config, secrets, logger)
        report = write_report(
            events,
            threats,
            actions,
            [log_metadata, api_metadata],
            notification,
            config,
            logger,
        )
        return 0 if report["run_status"] == "complete" else 1
    except (OSError, ValueError) as error:
        
        # Cбои источников обработаны выше; здесь ошибки настроек или записи
        
        if logger:
            logger.error(
                "Ошибка конфигурации или записи результатов: %s",
                type(error).__name__,
            )
        else:
            print(
                "Ошибка конфигурации или папки результатов: " + str(error),
                file=sys.stderr,
            )
        return 2
    finally:
        if logger:
            close_logger(logger)


if __name__ == "__main__":
    sys.exit(main())
