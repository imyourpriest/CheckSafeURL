"""Tests for CheckSafeURL."""

from __future__ import annotations

import argparse
import csv
import tempfile
import unittest
from pathlib import Path

import requests

from check_safe_url.cli import (
    API_ENDPOINT,
    CheckResult,
    SafeBrowsingClient,
    normalize_url,
    read_input,
    run,
    write_results,
)


class FakeResponse:
    """Minimal requests response replacement."""

    def __init__(self, payload: object, status_code: int = 200) -> None:
        self.payload = payload
        self.status_code = status_code

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def json(self) -> object:
        return self.payload


class FakeSession:
    """Capture client requests and return a prepared response."""

    def __init__(self, response: FakeResponse) -> None:
        self.response = response
        self.calls: list[dict[str, object]] = []

    def get(self, url: str, **kwargs: object) -> FakeResponse:
        self.calls.append({"url": url, **kwargs})
        return self.response


class FakeClient:
    """Client replacement used to test command behavior."""

    result = CheckResult("https://example.com/", "no_known_threats")

    def __init__(self, api_key: str, timeout: float) -> None:
        self.api_key = api_key
        self.timeout = timeout

    def __enter__(self) -> FakeClient:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def check_url(self, url: str) -> CheckResult:
        return CheckResult(
            url,
            self.result.status,
            self.result.threat_types,
            self.result.error,
        )


class NormalizeUrlTests(unittest.TestCase):
    def test_normalizes_scheme_and_removes_fragment(self) -> None:
        self.assertEqual(
            normalize_url(" HTTPS://example.com/a?b=1#section "),
            "https://example.com/a?b=1",
        )

    def test_rejects_unsupported_or_unsafe_shapes(self) -> None:
        invalid_values = (
            "",
            "example.com",
            "ftp://example.com",
            "https://user:secret@example.com",
            "https://example.com:99999",
            "https://example.com/a path",
        )
        for value in invalid_values:
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_url(value)


class CsvTests(unittest.TestCase):
    def test_read_input_handles_header_bom_blanks_duplicates_and_invalid_rows(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "input.csv")
            path.write_text(
                "\ufeffurl\nhttps://example.com/#one\n\nhttps://example.com/#two\nnot-a-url\n",
                encoding="utf-8",
            )

            entries = read_input(path)

        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].url, "https://example.com/")
        self.assertEqual(entries[0].validation_error, "")
        self.assertEqual(entries[1].url, "not-a-url")
        self.assertTrue(entries[1].validation_error)

    def test_write_results_uses_stable_schema(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "report.csv")
            write_results(
                path,
                [
                    CheckResult(
                        "https://example.test/",
                        "unsafe",
                        ("MALWARE", "SOCIAL_ENGINEERING"),
                    )
                ],
            )
            with path.open(encoding="utf-8", newline="") as report:
                rows = list(csv.DictReader(report))

        self.assertEqual(
            rows,
            [
                {
                    "url": "https://example.test/",
                    "status": "unsafe",
                    "threat_types": "MALWARE;SOCIAL_ENGINEERING",
                    "error": "",
                }
            ],
        )


class ClientTests(unittest.TestCase):
    def test_request_keeps_key_in_header_and_maps_no_threats(self) -> None:
        session = FakeSession(FakeResponse({}))
        client = SafeBrowsingClient("test-key", timeout=4.5, session=session)

        result = client.check_url("https://example.com/")

        self.assertEqual(result.status, "no_known_threats")
        self.assertEqual(len(session.calls), 1)
        call = session.calls[0]
        self.assertEqual(call["url"], API_ENDPOINT)
        self.assertEqual(call["params"], [("urls", "https://example.com/")])
        self.assertEqual(call["timeout"], 4.5)
        self.assertEqual(call["headers"]["x-goog-api-key"], "test-key")
        self.assertNotIn("test-key", str(call["url"]))

    def test_maps_and_sorts_reported_threat_types(self) -> None:
        session = FakeSession(
            FakeResponse(
                {
                    "threats": [
                        {"threatTypes": ["SOCIAL_ENGINEERING", "MALWARE"]},
                        {"threatTypes": ["MALWARE"]},
                    ]
                }
            )
        )

        result = SafeBrowsingClient("test-key", session=session).check_url("https://example.com/")

        self.assertEqual(result.status, "unsafe")
        self.assertEqual(result.threat_types, ("MALWARE", "SOCIAL_ENGINEERING"))

    def test_rejects_malformed_response(self) -> None:
        session = FakeSession(FakeResponse({"threats": "not-a-list"}))

        with self.assertRaisesRegex(ValueError, "must be a list"):
            SafeBrowsingClient("test-key", session=session).check_url("https://example.com/")


class CommandTests(unittest.TestCase):
    def make_arguments(self, input_path: Path, output_path: Path) -> argparse.Namespace:
        return argparse.Namespace(
            input=input_path,
            output=output_path,
            timeout=10.0,
            quiet=True,
        )

    def test_returns_known_threat_exit_code_and_writes_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory, "input.csv")
            output_path = Path(directory, "output.csv")
            input_path.write_text("https://example.com/\n", encoding="utf-8")
            FakeClient.result = CheckResult(
                "https://example.com/",
                "unsafe",
                ("MALWARE",),
            )

            exit_code = run(
                self.make_arguments(input_path, output_path),
                environ={"GOOGLE_SAFE_BROWSING_API_KEY": "test-key"},
                client_factory=FakeClient,
            )

            with output_path.open(encoding="utf-8", newline="") as report:
                rows = list(csv.DictReader(report))

        self.assertEqual(exit_code, 4)
        self.assertEqual(rows[0]["status"], "unsafe")

    def test_missing_key_is_a_configuration_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory, "input.csv")
            output_path = Path(directory, "output.csv")
            input_path.write_text("https://example.com/\n", encoding="utf-8")

            exit_code = run(
                self.make_arguments(input_path, output_path),
                environ={},
                client_factory=FakeClient,
            )

        self.assertEqual(exit_code, 2)
        self.assertFalse(output_path.exists())


if __name__ == "__main__":
    unittest.main()
