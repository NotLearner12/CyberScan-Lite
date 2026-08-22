import unittest
from unittest.mock import Mock, patch

import requests

from services import virustotal_service


class TestVirusTotalService(unittest.TestCase):

    def test_missing_api_key_returns_controlled_error(self) -> None:
        with patch.object(virustotal_service, "VT_API_KEY", None):
            result = virustotal_service.lookup_file_hash(
                sha256="a" * 64,
            )

        self.assertEqual(result["status"], "error")
        self.assertEqual(
            result["message"],
            "VirusTotal API key is missing.",
        )
        self.assertIsNone(result["stats"])
        self.assertEqual(result["flagged_engines"], [])

    def test_rate_limit_returns_controlled_result(self) -> None:
        fake_response = Mock()
        fake_response.status_code = 429
        fake_response.ok = False

        with (
            patch.object(
                virustotal_service,
                "VT_API_KEY",
                "fake-test-key",
            ),
            patch.object(
                virustotal_service.requests,
                "get",
                return_value=fake_response,
            ),
        ):
            result = virustotal_service.lookup_file_hash(
                sha256="b" * 64,
            )

        self.assertEqual(result["status"], "rate_limited")
        self.assertEqual(
            result["message"],
            "VirusTotal rate limit reached.",
        )
        self.assertIsNone(result["stats"])
        self.assertEqual(result["flagged_engines"], [])

    def test_timeout_returns_controlled_error(self) -> None:
        with (
            patch.object(
                virustotal_service,
                "VT_API_KEY",
                "fake-test-key",
            ),
            patch.object(
                virustotal_service.requests,
                "get",
                side_effect=requests.Timeout,
            ),
        ):
            result = virustotal_service.lookup_file_hash(
                sha256="c" * 64,
            )

        self.assertEqual(result["status"], "error")
        self.assertEqual(
            result["message"],
            "VirusTotal request timed out.",
        )
        self.assertIsNone(result["stats"])
        self.assertEqual(result["flagged_engines"], [])

    def test_connection_failure_returns_controlled_error(self) -> None:
        with (
            patch.object(
                virustotal_service,
                "VT_API_KEY",
                "fake-test-key",
            ),
            patch.object(
                virustotal_service.requests,
                "get",
                side_effect=requests.ConnectionError("network down"),
            ),
        ):
            result = virustotal_service.lookup_file_hash(
                sha256="d" * 64,
            )

        self.assertEqual(result["status"], "error")
        self.assertIn("VirusTotal request failed", result["message"])
        self.assertIsNone(result["stats"])
        self.assertEqual(result["flagged_engines"], [])

    def test_invalid_json_returns_controlled_error(self) -> None:
        fake_response = Mock()
        fake_response.status_code = 200
        fake_response.ok = True
        fake_response.json.side_effect = ValueError("invalid json")

        with (
            patch.object(
                virustotal_service,
                "VT_API_KEY",
                "fake-test-key",
            ),
            patch.object(
                virustotal_service.requests,
                "get",
                return_value=fake_response,
            ),
        ):
            result = virustotal_service.lookup_file_hash(
                sha256="e" * 64,
            )

        self.assertEqual(result["status"], "error")
        self.assertEqual(
            result["message"],
            "VirusTotal returned an invalid JSON response.",
        )
        self.assertIsNone(result["stats"])
        self.assertEqual(result["flagged_engines"], [])

    def test_generic_http_error_returns_controlled_error(self) -> None:
        fake_response = Mock()
        fake_response.status_code = 500
        fake_response.ok = False

        with (
            patch.object(
                virustotal_service,
                "VT_API_KEY",
                "fake-test-key",
            ),
            patch.object(
                virustotal_service.requests,
                "get",
                return_value=fake_response,
            ),
        ):
            result = virustotal_service.lookup_file_hash(
                sha256="f" * 64,
            )

        self.assertEqual(result["status"], "error")
        self.assertEqual(
            result["message"],
            "VirusTotal returned HTTP status 500.",
        )
        self.assertIsNone(result["stats"])
        self.assertEqual(result["flagged_engines"], [])

    def test_unknown_hash_returns_controlled_result(self) -> None:
        fake_response = Mock()
        fake_response.status_code = 404
        fake_response.ok = False

        with (
            patch.object(
                virustotal_service,
                "VT_API_KEY",
                "fake-test-key",
            ),
            patch.object(
                virustotal_service.requests,
                "get",
                return_value=fake_response,
            ) as mock_get,
        ):
            result = virustotal_service.lookup_file_hash(
                sha256="1" * 64,
            )

        self.assertEqual(result["status"], "unknown")
        self.assertEqual(
            result["message"],
            "Hash not found in VirusTotal.",
        )
        self.assertIsNone(result["stats"])
        self.assertEqual(result["flagged_engines"], [])
        self.assertEqual(result["flagged_engine_count"], 0)
        self.assertIsNone(result["detection_ratio"])

        mock_get.assert_called_once()
        fake_response.json.assert_not_called()

    def test_successful_clean_response(self) -> None:
        fake_response = Mock()
        fake_response.status_code = 200
        fake_response.ok = True
        fake_response.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "undetected": 60,
                        "harmless": 5,
                        "timeout": 0,
                    },
                    "last_analysis_results": {
                        "EngineA": {
                            "category": "undetected",
                            "result": None,
                        },
                        "EngineB": {
                            "category": "harmless",
                            "result": None,
                        },
                    },
                },
            },
        }

        with (
            patch.object(
                virustotal_service,
                "VT_API_KEY",
                "fake-test-key",
            ),
            patch.object(
                virustotal_service.requests,
                "get",
                return_value=fake_response,
            ),
        ):
            result = virustotal_service.lookup_file_hash(
                sha256="2" * 64,
            )

        self.assertEqual(result["status"], "found")
        self.assertEqual(result["assessment"], "clean")
        self.assertEqual(result["flagged_engines"], [])
        self.assertEqual(result["flagged_engine_count"], 0)
        self.assertEqual(result["detection_ratio"], "0/65")
        self.assertEqual(result["usable_engine_count"], 65)

    def test_zero_usable_engines_returns_inconclusive(self) -> None:
        fake_response = Mock()
        fake_response.status_code = 200
        fake_response.ok = True
        fake_response.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "undetected": 0,
                        "harmless": 0,
                        "timeout": 4,
                    },
                    "last_analysis_results": {
                        "EngineA": {
                            "category": "timeout",
                            "result": None,
                        },
                        "EngineB": {
                            "category": "failure",
                            "result": None,
                        },
                    },
                },
            },
        }

        with (
            patch.object(
                virustotal_service,
                "VT_API_KEY",
                "fake-test-key",
            ),
            patch.object(
                virustotal_service.requests,
                "get",
                return_value=fake_response,
            ),
        ):
            result = virustotal_service.lookup_file_hash(
                sha256="3" * 64,
            )

        self.assertEqual(result["status"], "found")
        self.assertEqual(result["assessment"], "inconclusive")
        self.assertEqual(result["usable_engine_count"], 0)
        self.assertEqual(result["unavailable_engine_count"], 4)
        self.assertEqual(result["detection_ratio"], "0/0")
        self.assertEqual(result["flagged_engine_count"], 0)

    def test_suspicious_only_response(self) -> None:
        fake_response = Mock()
        fake_response.status_code = 200
        fake_response.ok = True
        fake_response.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 2,
                        "undetected": 50,
                        "harmless": 5,
                        "timeout": 1,
                    },
                    "last_analysis_results": {
                        "EngineA": {
                            "category": "suspicious",
                            "result": "Suspicious file",
                        },
                        "EngineB": {
                            "category": "suspicious",
                            "result": "Heuristic warning",
                        },
                        "EngineC": {
                            "category": "undetected",
                            "result": None,
                        },
                    },
                },
            },
        }

        with (
            patch.object(
                virustotal_service,
                "VT_API_KEY",
                "fake-test-key",
            ),
            patch.object(
                virustotal_service.requests,
                "get",
                return_value=fake_response,
            ),
        ):
            result = virustotal_service.lookup_file_hash(
                sha256="4" * 64,
            )

        self.assertEqual(result["status"], "found")
        self.assertEqual(result["assessment"], "suspicious")
        self.assertEqual(result["detection_ratio"], "2/57")
        self.assertEqual(result["flagged_engine_count"], 2)
        self.assertEqual(len(result["flagged_engines"]), 2)

    def test_malicious_only_response(self) -> None:
        fake_response = Mock()
        fake_response.status_code = 200
        fake_response.ok = True
        fake_response.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 3,
                        "suspicious": 0,
                        "undetected": 40,
                        "harmless": 10,
                        "timeout": 2,
                    },
                    "last_analysis_results": {
                        "EngineA": {
                            "category": "malicious",
                            "result": "Trojan.Test",
                        },
                        "EngineB": {
                            "category": "malicious",
                            "result": "Malware.Generic",
                        },
                        "EngineC": {
                            "category": "malicious",
                            "result": "Win32.BadFile",
                        },
                    },
                },
            },
        }

        with (
            patch.object(
                virustotal_service,
                "VT_API_KEY",
                "fake-test-key",
            ),
            patch.object(
                virustotal_service.requests,
                "get",
                return_value=fake_response,
            ),
        ):
            result = virustotal_service.lookup_file_hash(
                sha256="5" * 64,
            )

        self.assertEqual(result["status"], "found")
        self.assertEqual(result["assessment"], "malicious")
        self.assertEqual(result["detection_ratio"], "3/53")
        self.assertEqual(result["flagged_engine_count"], 3)
        self.assertEqual(len(result["flagged_engines"]), 3)

    def test_mixed_malicious_and_suspicious_response(self) -> None:
        fake_response = Mock()
        fake_response.status_code = 200
        fake_response.ok = True
        fake_response.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 4,
                        "suspicious": 2,
                        "undetected": 30,
                        "harmless": 10,
                        "timeout": 3,
                    },
                    "last_analysis_results": {
                        "EngineA": {
                            "category": "malicious",
                            "result": "Trojan.Generic",
                        },
                        "EngineB": {
                            "category": "malicious",
                            "result": "Backdoor.Agent",
                        },
                        "EngineC": {
                            "category": "malicious",
                            "result": "Riskware.Tool",
                        },
                        "EngineD": {
                            "category": "malicious",
                            "result": "Malware.Sample",
                        },
                        "EngineE": {
                            "category": "suspicious",
                            "result": "Suspicious behavior",
                        },
                        "EngineF": {
                            "category": "suspicious",
                            "result": "Heuristic alert",
                        },
                    },
                },
            },
        }

        with (
            patch.object(
                virustotal_service,
                "VT_API_KEY",
                "fake-test-key",
            ),
            patch.object(
                virustotal_service.requests,
                "get",
                return_value=fake_response,
            ),
        ):
            result = virustotal_service.lookup_file_hash(
                sha256="6" * 64,
            )

        self.assertEqual(result["status"], "found")
        self.assertEqual(result["assessment"], "malicious")
        self.assertEqual(result["detection_ratio"], "6/46")
        self.assertEqual(result["flagged_engine_count"], 6)
        self.assertEqual(len(result["flagged_engines"]), 6)


if __name__ == "__main__":
    unittest.main()