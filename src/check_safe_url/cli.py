"""Command-line interface and Safe Browsing client."""

from __future__ import annotations

import argparse
import csv
import os
import sys
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

API_ENDPOINT = "https://safebrowsing.googleapis.com/v5/urls:search"
API_KEY_ENV = "GOOGLE_SAFE_BROWSING_API_KEY"
USER_AGENT = "CheckSafeURL/2.0 (+https://github.com/imyourpriest/CheckSafeURL)"
OUTPUT_FIELDS = ("url", "status", "threat_types", "error")


@dataclass(frozen=True)
class InputEntry:
    """One distinct input row after parsing."""

    url: str
    validation_error: str = ""


@dataclass(frozen=True)
class CheckResult:
    """The serializable result of one URL lookup."""

    url: str
    status: str
    threat_types: tuple[str, ...] = ()
    error: str = ""

    def as_row(self) -> dict[str, str]:
        """Return the stable CSV representation."""
        return {
            "url": self.url,
            "status": self.status,
            "threat_types": ";".join(self.threat_types),
            "error": self.error,
        }


def normalize_url(raw_url: str) -> str:
    """Validate an absolute HTTP(S) URL and remove its fragment."""
    candidate = raw_url.strip()
    if not candidate:
        raise ValueError("URL is empty")
    if any(character.isspace() for character in candidate):
        raise ValueError("URL must not contain whitespace")

    try:
        parts = urlsplit(candidate)
        port = parts.port
    except ValueError as error:
        raise ValueError(f"URL is malformed: {error}") from error

    if parts.scheme.lower() not in {"http", "https"}:
        raise ValueError("URL must use http or https")
    if not parts.hostname:
        raise ValueError("URL must include a host")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URL must not contain embedded credentials")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("URL port must be between 1 and 65535")

    return parts._replace(scheme=parts.scheme.lower(), fragment="").geturl()


def read_input(path: Path) -> list[InputEntry]:
    """Read, validate, and deduplicate the first column of an input CSV."""
    entries: list[InputEntry] = []
    seen_urls: set[str] = set()

    with path.open("r", encoding="utf-8-sig", newline="") as input_file:
        reader = csv.reader(input_file)
        for row_number, row in enumerate(reader, start=1):
            if not row or not row[0].strip():
                continue

            raw_url = row[0].strip()
            if row_number == 1 and raw_url.casefold() in {"url", "urls"}:
                continue

            try:
                normalized = normalize_url(raw_url)
            except ValueError as error:
                entries.append(InputEntry(raw_url, clean_error(error)))
                continue

            if normalized not in seen_urls:
                entries.append(InputEntry(normalized))
                seen_urls.add(normalized)

    return entries


def build_session() -> requests.Session:
    """Build a session with bounded retries for temporary failures."""
    retry_policy = Retry(
        total=3,
        connect=3,
        read=3,
        status=3,
        allowed_methods=frozenset({"GET"}),
        status_forcelist=(429, 500, 502, 503, 504),
        backoff_factor=0.5,
        respect_retry_after_header=True,
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry_policy)
    session = requests.Session()
    session.mount("https://", adapter)
    return session


class SafeBrowsingClient:
    """Small client for the Google Safe Browsing v5 URL search endpoint."""

    def __init__(
        self,
        api_key: str,
        timeout: float = 10.0,
        session: requests.Session | None = None,
    ) -> None:
        if not api_key.strip():
            raise ValueError("API key must not be empty")
        if timeout <= 0:
            raise ValueError("Timeout must be greater than zero")

        self._api_key = api_key
        self._timeout = timeout
        self._session = session or build_session()
        self._owns_session = session is None

    def __enter__(self) -> SafeBrowsingClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Close a session created by this client."""
        if self._owns_session:
            self._session.close()

    def check_url(self, url: str) -> CheckResult:
        """Look up one URL and map the validated response to a result."""
        response = self._session.get(
            API_ENDPOINT,
            params=[("urls", url)],
            headers={
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
                "x-goog-api-key": self._api_key,
            },
            timeout=self._timeout,
        )
        response.raise_for_status()
        payload: Any = response.json()

        if not isinstance(payload, dict):
            raise ValueError("Safe Browsing response must be a JSON object")
        threats = payload.get("threats", [])
        if not isinstance(threats, list):
            raise ValueError("Safe Browsing response field 'threats' must be a list")

        threat_types: set[str] = set()
        for threat in threats:
            if not isinstance(threat, dict):
                raise ValueError("Safe Browsing response contains an invalid threat")
            reported_types = threat.get("threatTypes", [])
            if not isinstance(reported_types, list) or not all(
                isinstance(item, str) for item in reported_types
            ):
                raise ValueError("Safe Browsing response contains invalid threat types")
            threat_types.update(reported_types)

        if threats:
            return CheckResult(url, "unsafe", tuple(sorted(threat_types)))
        return CheckResult(url, "no_known_threats")


def clean_error(error: BaseException) -> str:
    """Collapse an exception to a short, single-line report value."""
    message = " ".join(str(error).split())
    return (message or error.__class__.__name__)[:500]


def write_results(path: Path, results: Sequence[CheckResult]) -> None:
    """Write results atomically using a temporary file beside the destination."""
    parent = path.parent
    temporary_path: Path | None = None

    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            newline="",
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=parent,
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            writer = csv.DictWriter(temporary_file, fieldnames=OUTPUT_FIELDS)
            writer.writeheader()
            writer.writerows(result.as_row() for result in results)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())

        os.replace(temporary_path, path)
    except BaseException:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line parser."""
    parser = argparse.ArgumentParser(
        description="Check URLs from a CSV file against Google Safe Browsing v5.",
        epilog=(
            "Safe Browsing is for non-commercial use. A result of no_known_threats "
            "is not a guarantee that a URL is safe."
        ),
    )
    parser.add_argument("input", type=Path, help="CSV whose first column contains URLs")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("URLlist.csv"),
        help="output CSV path (default: URLlist.csv)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="per-request timeout in seconds (default: 10)",
    )
    parser.add_argument("--quiet", action="store_true", help="hide per-URL progress")
    return parser


def run(
    arguments: argparse.Namespace,
    *,
    environ: Mapping[str, str] | None = None,
    client_factory: Callable[..., SafeBrowsingClient] = SafeBrowsingClient,
) -> int:
    """Execute one command invocation and return its process exit code."""
    environment = os.environ if environ is None else environ
    api_key = environment.get(API_KEY_ENV, "").strip()
    if not api_key:
        print(
            f"error: set {API_KEY_ENV} to a restricted Google Safe Browsing API key",
            file=sys.stderr,
        )
        return 2
    if arguments.timeout <= 0:
        print("error: --timeout must be greater than zero", file=sys.stderr)
        return 2

    try:
        entries = read_input(arguments.input)
    except (OSError, csv.Error) as error:
        print(f"error: could not read {arguments.input}: {clean_error(error)}", file=sys.stderr)
        return 2

    if not entries:
        print("error: the input CSV contains no URLs", file=sys.stderr)
        return 2

    results: list[CheckResult] = []
    try:
        with client_factory(api_key, timeout=arguments.timeout) as client:
            for entry in entries:
                if entry.validation_error:
                    results.append(
                        CheckResult(entry.url, "invalid_url", error=entry.validation_error)
                    )
                    continue

                if not arguments.quiet:
                    print(f"Checking {entry.url} ...", file=sys.stderr)
                try:
                    results.append(client.check_url(entry.url))
                except (requests.RequestException, ValueError) as error:
                    results.append(CheckResult(entry.url, "api_error", error=clean_error(error)))
    except (OSError, ValueError) as error:
        print(f"error: could not initialize the client: {clean_error(error)}", file=sys.stderr)
        return 2

    try:
        write_results(arguments.output, results)
    except OSError as error:
        print(f"error: could not write {arguments.output}: {clean_error(error)}", file=sys.stderr)
        return 2

    counts = Counter(result.status for result in results)
    summary = ", ".join(f"{status}={count}" for status, count in sorted(counts.items()))
    print(f"Wrote {len(results)} results to {arguments.output} ({summary})", file=sys.stderr)

    if counts["api_error"]:
        return 3
    if counts["invalid_url"]:
        return 2
    if counts["unsafe"]:
        return 4
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments and run the application."""
    return run(build_parser().parse_args(argv))
