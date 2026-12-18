"""Автотесты анализа, риска, конфигурации и обработки ошибок.
Запуск: python -m unittest -v. Личные ключи API не требуются"""

import contextlib
import copy
import io
import json
import logging
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import requests

import threat_monitor_advanced as monitor
from demo_api_advanced import demo_api

ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / "virustotal_demo_advanced.json"
LOG = ROOT / "eve_advanced.json"


def settings():
    """Загрузить параметры учебного примера без изменения JSON-файла"""

    return monitor.load_config(monitor.build_parser().parse_args([]))


def quiet_logger():
    """Создать журнал без консольного вывода для отдельных проверок"""

    logger = logging.getLogger("threat_monitor_tests")
    logger.handlers = [logging.NullHandler()]
    logger.propagate = False
    return logger


def run_monitor(arguments):
    """Выполнить CLI и вернуть код завершения вместе с его выводом"""

    console = io.StringIO()
    with contextlib.redirect_stdout(console), contextlib.redirect_stderr(
        console
    ):
        code = monitor.main(arguments)
    return code, console.getvalue()


def response(status=200, payload=None):
    """Создать HTTP-ответ requests для теста без сетевого запроса"""

    result = requests.Response()
    result.status_code = status
    result._content = json.dumps(payload).encode("utf-8")
    result.headers["Content-Type"] = "application/json"
    return result


def small_event(seconds, kind="request", ip="10.0.0.10", line=1):
    """Создать одно DNS-событие с фиксированным временем UTC"""

    return {
        "timestamp": datetime(2026, 1, 1, tzinfo=timezone.utc)
        + timedelta(seconds=seconds),
        "src_ip": ip,
        "dest_ip": "192.0.2.53",
        "event_type": "dns",
        "entity_ip": ip if kind in {"request", "query"} else None,
        "alert_severity": None,
        "signature": None,
        "dns_type": kind,
        "dns_names": ["test.example"],
        "line_number": line,
    }


class LogAnalysisTests(unittest.TestCase):
    """Проверки EVE, временных окон и принадлежности событий IP"""

    def test_sample_event_counts(self):
        events, state = monitor.load_eve(LOG, quiet_logger())
        self.assertEqual(len(events), 39)
        self.assertEqual(
            state["event_types"], {"dns": 30, "flow": 3, "alert": 6}
        )
        self.assertEqual(state["status"], "ok")

    def test_equivalent_timezone_formats(self):
        values = [
            "2026-01-01T10:00:00+0300",
            "2026-01-01T10:00:00+03:00",
            "2026-01-01T07:00:00Z",
        ]
        self.assertEqual(
            len({monitor.parse_timestamp(value) for value in values}), 1
        )

    def test_timezone_is_required(self):
        with self.assertRaises(ValueError):
            monitor.parse_timestamp("2026-01-01T10:00:00")

    # Разделение по календарным минутам пропустило бы этот DNS-всплеск
    def test_sliding_window_crosses_minute_boundary(self):
        records = [
            small_event(57 + index * 3, line=index + 1) for index in range(12)
        ]
        peak = monitor.peak_window(records, 60)
        self.assertEqual(peak["count"], 12)
        self.assertEqual(len(peak["lines"]), 12)

    # Разница в одну сотую секунды проверяет включение границы окна
    def test_exact_window_boundary_is_inclusive(self):
        self.assertEqual(
            monitor.peak_window([small_event(0), small_event(60)], 60)[
                "count"
            ],
            2,
        )
        self.assertEqual(
            monitor.peak_window([small_event(0), small_event(60.01)], 60)[
                "count"
            ],
            1,
        )

    def test_slow_queries_are_not_a_burst(self):
        records = [small_event(index * 61) for index in range(12)]
        self.assertEqual(monitor.peak_window(records, 60)["count"], 1)

    def test_dns_responses_are_excluded_from_frequency(self):
        records = [
            small_event(index, kind="answer" if index % 2 else "response")
            for index in range(30)
        ]
        self.assertEqual(monitor.summarize_logs(records, settings()), {})

    def test_dns_clients_are_separate(self):
        records = [
            small_event(index, ip="10.0.0.{}".format(10 + index % 2))
            for index in range(12)
        ]
        groups = monitor.summarize_logs(records, settings())
        self.assertEqual(
            {row["dns_peak"]["count"] for row in groups.values()}, {6}
        )

    def test_outbound_alert_is_attributed_to_external_ip(self):
        events, _ = monitor.load_eve(LOG, quiet_logger())
        groups = monitor.summarize_logs(events, settings())
        self.assertEqual(groups["203.0.113.20"]["alert_count"], 2)
        self.assertEqual(groups["10.0.0.20"]["alert_count"], 0)

    def test_missing_log_is_unavailable_without_exception(self):
        with tempfile.TemporaryDirectory() as directory:
            events, state = monitor.load_eve(
                Path(directory) / "absent.json", quiet_logger()
            )
        self.assertEqual(events, [])
        self.assertEqual(state["status"], "unavailable")
        self.assertIn("log_file_not_found", state["issues"])

    def test_corrupt_rows_do_not_discard_good_events(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "eve_advanced.json"
            good = LOG.read_text(encoding="utf-8").splitlines()[0]
            path.write_text("{broken\n" + good + "\n", encoding="utf-8")
            events, state = monitor.load_eve(path, quiet_logger())
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["line_number"], 2)
        self.assertEqual(state["status"], "partial")
        self.assertEqual(state["invalid_lines"], 1)

    def test_completely_broken_or_empty_log_does_not_crash(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "eve_advanced.json"
            for content in ("", "{broken\n", "[]\n"):
                path.write_text(content, encoding="utf-8")
                events, state = monitor.load_eve(path, quiet_logger())
                self.assertEqual(events, [])
                self.assertEqual(state["status"], "unavailable")


class RiskTests(unittest.TestCase):
    """Проверки формулы, границ уровней и корреляции источников"""

    @classmethod
    def setUpClass(cls):
        """Подготовить общий набор журналов и ответов API для риска"""

        cls.config = settings()
        events, _ = monitor.load_eve(LOG, quiet_logger())
        cls.groups = monitor.summarize_logs(events, cls.config)
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))["responses"]
        cls.reputations = []
        for ip, payload in fixture.items():
            stats = payload["data"]["attributes"]["last_analysis_stats"]
            cls.reputations.append(dict(ip=ip, status="ok", **stats))

    def test_risk_formula_uses_three_factors(self):
        reputation = next(
            row for row in self.reputations if row["ip"] == "198.51.100.10"
        )
        risk = monitor.calculate_risk(
            self.groups["198.51.100.10"],
            reputation,
            self.config,
            "198.51.100.10",
        )
        # Нормированные T=1, F=0.3 и A=1 дают 82.5 балла
        self.assertEqual(risk["risk_score"], 82.5)
        self.assertEqual(risk["risk_level_key"], "critical")
        self.assertEqual(len(risk["risk_factors"]), 3)

    def test_risk_level_boundaries(self):
        thresholds = self.config["risk"]["thresholds"]
        expected = [
            (0, "low"),
            (24.99, "low"),
            (25, "medium"),
            (49.99, "medium"),
            (50, "high"),
            (74.99, "high"),
            (75, "critical"),
            (100, "critical"),
        ]
        for score, level in expected:
            self.assertEqual(monitor.classify_risk(score, thresholds), level)

    def test_missing_api_is_not_zero_reputation(self):
        risk = monitor.calculate_risk(
            self.groups["198.51.100.10"], None, self.config, "198.51.100.10"
        )
        self.assertIsNone(risk["risk_factors"]["virustotal"]["value"])
        self.assertTrue(risk["risk_is_lower_bound"])
        self.assertIn("virustotal", risk["missing_factors"])

    def test_internal_ip_uses_two_available_log_factors(self):
        risk = monitor.calculate_risk(
            self.groups["10.0.0.10"], None, self.config, "10.0.0.10"
        )
        self.assertEqual(risk["risk_score"], 55)
        self.assertFalse(risk["risk_is_lower_bound"])
        self.assertFalse(risk["risk_factors"]["virustotal"]["applicable"])

    def test_correlation_produces_one_threat_per_ip_and_all_levels(self):
        threats = monitor.correlate_threats(
            self.groups, self.reputations, self.config
        )
        self.assertEqual(len(threats), 4)
        self.assertEqual(len({row["ip"] for row in threats}), 4)
        self.assertEqual(
            {row["risk_level_key"] for row in threats},
            set(monitor.LEVEL_NAMES),
        )
        self.assertEqual(sum(len(row["sources"]) == 2 for row in threats), 3)

    def test_clean_api_only_address_is_not_a_threat(self):
        rows = [row for row in self.reputations if row["ip"] == "192.0.2.53"]
        self.assertEqual(monitor.correlate_threats({}, rows, self.config), [])

    def test_score_is_bounded_even_for_large_counts(self):
        local = copy.deepcopy(self.groups["198.51.100.10"])
        local["frequency_peak"]["count"] = 100000
        reputation = {"status": "ok", "malicious": 9999, "suspicious": 9999}
        risk = monitor.calculate_risk(
            local, reputation, self.config, "198.51.100.10"
        )
        self.assertEqual(risk["risk_score"], 100)

    def test_reaction_depends_on_all_four_levels(self):
        threats = monitor.correlate_threats(
            self.groups, self.reputations, self.config
        )
        actions = monitor.respond(threats, quiet_logger())
        by_ip = {row["ip"]: row for row in actions}
        self.assertEqual(
            by_ip["198.51.100.10"]["actions"],
            ["simulate_block", "notify_console"],
        )
        self.assertEqual(by_ip["10.0.0.10"]["actions"], ["notify_console"])
        self.assertEqual(
            by_ip["203.0.113.20"]["actions"], ["log", "queue_review"]
        )
        self.assertEqual(by_ip["198.51.100.88"]["actions"], ["log"])
        self.assertTrue(
            all(not row["executed_on_firewall"] for row in actions)
        )


class ApiTests(unittest.TestCase):
    """Проверки HTTP-клиента без обращения к настоящему VirusTotal."""

    # Реальный HTTP в этом тесте ограничен локальным адресом 127.0.0.1
    def test_local_http_api_returns_synthetic_stats(self):
        with demo_api(FIXTURE) as base_url:
            with monitor.VirusTotalClient(base_url, local_demo=True) as client:
                result = client.lookup("198.51.100.10")
        self.assertEqual(result["malicious"], 12)
        self.assertEqual(result["http_status"], 200)

    def test_http_request_has_key_timeout_and_no_redirects(self):
        payload = json.loads(FIXTURE.read_text(encoding="utf-8"))["responses"][
            "192.0.2.53"
        ]
        with monitor.VirusTotalClient(
            "https://example.test/api/v3", "test-key"
        ) as client:
            with patch.object(
                client.session, "get", return_value=response(200, payload)
            ) as get:
                client.lookup("192.0.2.53")
        self.assertEqual(client.session.headers["x-apikey"], "test-key")
        self.assertFalse(get.call_args[1]["allow_redirects"])
        self.assertEqual(get.call_args[1]["timeout"], (5.0, 10.0))

    def test_timeout_message_hides_raw_exception(self):
        with monitor.VirusTotalClient("https://example.test/api/v3") as client:
            with patch.object(
                client.session,
                "get",
                side_effect=requests.Timeout("secret-canary"),
            ):
                with self.assertRaises(monitor.ApiError) as error:
                    client.lookup("8.8.8.8")
        self.assertEqual(error.exception.code, "timeout")
        self.assertNotIn("secret-canary", str(error.exception))

    def test_network_failure_is_caught(self):
        with monitor.VirusTotalClient("https://example.test/api/v3") as client:
            with patch.object(
                client.session, "get", side_effect=requests.ConnectionError()
            ):
                with self.assertRaises(monitor.ApiError) as error:
                    client.lookup("8.8.8.8")
        self.assertEqual(error.exception.code, "network_error")

    def test_missing_stats_are_not_clean(self):
        payload = {
            "data": {"id": "8.8.8.8", "type": "ip_address", "attributes": {}}
        }
        with monitor.VirusTotalClient("https://example.test/api/v3") as client:
            with patch.object(
                client.session, "get", return_value=response(200, payload)
            ):
                with self.assertRaises(monitor.ApiError) as error:
                    client.lookup("8.8.8.8")
        self.assertEqual(error.exception.code, "invalid_response")

    def test_http_404_is_explicit_error(self):
        with demo_api(FIXTURE) as base_url:
            with monitor.VirusTotalClient(base_url, local_demo=True) as client:
                with self.assertRaises(monitor.ApiError) as error:
                    client.lookup("192.0.2.200")
        self.assertEqual(error.exception.status_code, 404)

    # После 429 следующий адрес должен остаться в списке непроверенных
    def test_http_429_stops_polling_and_records_unchecked_ips(self):
        config = settings()
        metadata = {"candidate_ips": ["8.8.8.8", "1.1.1.1"], "issues": []}
        with monitor.VirusTotalClient("https://example.test/api/v3") as client:
            with patch.object(
                client,
                "lookup",
                side_effect=monitor.ApiError("quota", "http_error", 429),
            ) as lookup:
                results, state = monitor.query_ips(
                    client,
                    metadata["candidate_ips"],
                    config,
                    metadata,
                    quiet_logger(),
                )
        self.assertEqual(lookup.call_count, 1)
        self.assertEqual(state["unchecked_ips"], ["1.1.1.1"])
        self.assertEqual(state["status"], "unavailable")
        self.assertNotIn("malicious", results[0])

    def test_timeout_does_not_prevent_next_ip(self):
        config = settings()
        metadata = {"candidate_ips": ["8.8.8.8", "1.1.1.1"], "issues": []}
        ok = {"ip": "1.1.1.1", "status": "ok", "malicious": 0, "suspicious": 0}
        with monitor.VirusTotalClient("https://example.test/api/v3") as client:
            with patch.object(
                client,
                "lookup",
                side_effect=[monitor.ApiError("timeout", "timeout"), ok],
            ):
                results, state = monitor.query_ips(
                    client,
                    metadata["candidate_ips"],
                    config,
                    metadata,
                    quiet_logger(),
                )
        self.assertEqual(len(results), 2)
        self.assertEqual(state["status"], "partial")

    def test_unique_ips_are_queried_once(self):
        config = settings()
        events, _ = monitor.load_eve(LOG, quiet_logger())
        results, state = monitor.collect_api(
            events, config, {}, quiet_logger()
        )
        self.assertEqual(len(results), 4)
        self.assertEqual(state["request_count"], 4)

    def test_live_missing_key_does_not_attempt_network(self):
        config = settings()
        config.update(mode="live", api_ips=["8.8.8.8"])
        with patch("requests.Session.get") as get:
            _, state = monitor.collect_api([], config, {}, quiet_logger())
        get.assert_not_called()
        self.assertIn("missing_api_key", state["issues"])


class ConfigTests(unittest.TestCase):
    """Проверки JSON, CLI и приоритета переменных окружения"""

    def test_cli_overrides_external_settings(self):
        args = monitor.build_parser().parse_args(
            ["--dns-threshold", "15", "--format", "csv", "--api-limit", "2"]
        )
        config = monitor.load_config(args)
        self.assertEqual(config["dns_threshold"], 15)
        self.assertEqual(config["report_format"], "csv")
        self.assertEqual(config["api_limit"], 2)

    def test_config_paths_are_relative_to_config_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            path.write_text(
                (ROOT / "config_advanced.example.json").read_text(
                    encoding="utf-8"
                ),
                encoding="utf-8",
            )
            args = monitor.build_parser().parse_args(["--config", str(path)])
            config = monitor.load_config(args)
            self.assertEqual(
                Path(config["log_path"]), Path(directory) / "eve_advanced.json"
            )

    def test_invalid_risk_weights_are_rejected(self):
        config = settings()
        config["risk"]["weights"]["frequency"] = 200
        with self.assertRaises(ValueError):
            monitor.validate_config(config)

    def test_invalid_level_order_is_rejected(self):
        config = settings()
        config["risk"]["thresholds"]["high"] = 20
        with self.assertRaises(ValueError):
            monitor.validate_config(config)

    def test_env_file_and_environment_precedence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.advanced"
            path.write_text(
                "VT_API_KEY='file-value'\nTELEGRAM_CHAT_ID=123\n",
                encoding="utf-8",
            )
            with patch.dict(
                os.environ, {"VT_API_KEY": "environment-value"}, clear=True
            ):
                secrets = monitor.load_secrets(path, quiet_logger())
        self.assertEqual(secrets["VT_API_KEY"], "environment-value")
        self.assertEqual(secrets["TELEGRAM_CHAT_ID"], "123")

    def test_nonpositive_threshold_is_rejected_by_argparse(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                monitor.build_parser().parse_args(["--dns-threshold", "0"])
        self.assertEqual(error.exception.code, 2)

    def test_missing_config_has_readable_error_without_traceback(self):
        code, console = run_monitor(
            ["--config", str(ROOT / "absent-config_advanced.json")]
        )
        self.assertEqual(code, 2)
        self.assertIn("конфигурац", console)
        self.assertNotIn("Traceback", console)


class IntegrationTests(unittest.TestCase):
    """Проверки полного запуска и продолжения после сбоев"""

    def test_base_and_advanced_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            code, console = run_monitor(
                ["--mode", "demo", "--output", directory]
            )
            output = Path(directory)
            report = json.loads(
                (output / "report_advanced.json").read_text(encoding="utf-8")
            )
            self.assertEqual(code, 0)
            self.assertEqual(report["run_status"], "complete")
            self.assertEqual(report["summary"]["events_analyzed"], 39)
            self.assertEqual(report["summary"]["threats_total"], 4)
            self.assertEqual(
                report["summary"]["threats_by_risk_level"],
                dict.fromkeys(monitor.LEVEL_NAMES, 1),
            )
            self.assertEqual(report["summary"]["simulated_blocks"], 1)
            self.assertEqual(report["summary"]["console_notifications"], 2)
            self.assertTrue(report["api_is_simulated"])
            csv = pd.read_csv(output / "findings_advanced.csv")
            self.assertEqual(len(csv), 4)
            self.assertIn("risk_score", csv.columns)
            for name in ("top_ips_advanced.png", "risk_levels_advanced.png"):
                self.assertEqual(
                    (output / name).read_bytes()[:8], b"\x89PNG\r\n\x1a\n"
                )
            self.assertNotIn("ЗАПИСЬ В ЖУРНАЛ: IP 198.51.100.88", console)
            self.assertIn(
                "ЗАПИСЬ В ЖУРНАЛ: IP 198.51.100.88",
                (output / "monitor_advanced.log").read_text(encoding="utf-8"),
            )
            for threat in report["threats"]:
                self.assertTrue(0 <= threat["risk_score"] <= 100)
                self.assertGreaterEqual(
                    sum(
                        f["available"] for f in threat["risk_factors"].values()
                    ),
                    2,
                )

    # Сбой журнала не должен останавливать независимый источник API
    def test_missing_log_still_uses_api_and_writes_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            code, console = run_monitor(
                ["--log", str(output / "absent.json"), "--output", directory]
            )
            report = json.loads(
                (output / "report_advanced.json").read_text(encoding="utf-8")
            )
            self.assertEqual(code, 1)
            self.assertEqual(report["sources"][0]["status"], "unavailable")
            self.assertEqual(report["sources"][1]["status"], "ok")
            self.assertEqual(report["summary"]["threats_total"], 2)
            self.assertTrue((output / "risk_levels_advanced.png").is_file())
            self.assertNotIn("Traceback", console)

    def test_broken_log_still_uses_api(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            path = output / "broken.json"
            path.write_text("{broken\n", encoding="utf-8")
            code, _ = run_monitor(["--log", str(path), "--output", directory])
            report = json.loads(
                (output / "report_advanced.json").read_text(encoding="utf-8")
            )
            self.assertEqual(code, 1)
            self.assertEqual(report["sources"][0]["invalid_lines"], 1)
            self.assertEqual(report["sources"][1]["successful_requests"], 4)

    def test_api_unavailable_still_analyzes_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            config = settings()
            config["demo_api_fixture"] = str(
                Path(directory) / "absent-api.json"
            )
            config["output_dir"] = directory
            path = Path(directory) / "settings.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            code, console = run_monitor(["--config", str(path)])
            report = json.loads(
                (Path(directory) / "report_advanced.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(code, 1)
            self.assertEqual(report["summary"]["threats_total"], 4)
            self.assertEqual(report["sources"][0]["status"], "ok")
            self.assertEqual(report["sources"][1]["status"], "unavailable")
            self.assertNotIn("Traceback", console)

    def test_both_sources_missing_still_create_empty_report_and_charts(self):
        with tempfile.TemporaryDirectory() as directory:
            config = settings()
            config.update(
                log_path=str(Path(directory) / "absent-eve_advanced.json"),
                demo_api_fixture=str(Path(directory) / "absent-api.json"),
                output_dir=directory,
            )
            path = Path(directory) / "settings.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            code, _ = run_monitor(["--config", str(path)])
            report = json.loads(
                (Path(directory) / "report_advanced.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(code, 1)
            self.assertEqual(report["summary"]["threats_total"], 0)
            self.assertTrue(
                pd.read_csv(Path(directory) / "findings_advanced.csv").empty
            )
            self.assertTrue(
                (Path(directory) / "risk_levels_advanced.png").is_file()
            )

    def test_csv_report_format_is_respected(self):
        with tempfile.TemporaryDirectory() as directory:
            code, _ = run_monitor(["--format", "csv", "--output", directory])
            self.assertEqual(code, 0)
            self.assertTrue(
                (Path(directory) / "findings_advanced.csv").is_file()
            )
            self.assertFalse(
                (Path(directory) / "report_advanced.json").exists()
            )

    def test_secrets_are_not_written_to_reports_or_log(self):
        with tempfile.TemporaryDirectory() as directory:
           
            # Контрольная строка должна отсутствовать во всех выходных файлах.
            
            marker = "secret-canary-must-stay-private"
            with patch.dict(
                os.environ, {name: marker for name in monitor.SECRET_NAMES}
            ):
                code, console = run_monitor(["--output", directory])
            self.assertEqual(code, 0)
            self.assertNotIn(marker, console)
            for name in (
                "report_advanced.json",
                "findings_advanced.csv",
                "actions_advanced.jsonl",
                "monitor_advanced.log",
            ):
                self.assertNotIn(
                    marker,
                    (Path(directory) / name).read_text(encoding="utf-8-sig"),
                )


class TelegramTests(unittest.TestCase):
    """Проверки включения Telegram без реальной отправки сообщений"""

    def test_disabled_notifications_do_not_send_requests(self):
        with patch("requests.Session.post") as post:
            state = monitor.notify_telegram([], settings(), {}, quiet_logger())
        post.assert_not_called()
        self.assertEqual(state["status"], "disabled")

    def test_missing_credentials_do_not_abort_analysis(self):
        config = settings()
        config["telegram_enabled"] = True
        threat = {
            "ip": "192.0.2.1",
            "risk_level_key": "high",
            "risk_level": "высокий",
            "risk_score": 60,
        }
        state = monitor.notify_telegram([threat], config, {}, quiet_logger())
        self.assertEqual(state["status"], "error")

    def test_opt_in_sends_only_high_and_critical(self):
        config = settings()
        config["telegram_enabled"] = True
        rows = [
            {
                "ip": "192.0.2.1",
                "risk_level_key": "high",
                "risk_level": "высокий",
                "risk_score": 60,
            },
            {
                "ip": "192.0.2.2",
                "risk_level_key": "low",
                "risk_level": "низкий",
                "risk_score": 5,
            },
        ]
        secrets = {
            "TELEGRAM_BOT_TOKEN": "test-bot-token",
            "TELEGRAM_CHAT_ID": "123",
        }
        with patch(
            "requests.Session.post", return_value=response(200, {"ok": True})
        ) as post:
            state = monitor.notify_telegram(
                rows, config, secrets, quiet_logger()
            )
        self.assertEqual(state["status"], "sent")
        self.assertIn("192.0.2.1", post.call_args[1]["json"]["text"])
        self.assertNotIn("192.0.2.2", post.call_args[1]["json"]["text"])


if __name__ == "__main__":
    unittest.main()
