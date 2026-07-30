# CheckSafeURL

CheckSafeURL checks URLs from a CSV file against the current Google Safe
Browsing URL search API and writes a deterministic CSV report.

The original proof of concept has been modernized into a small, tested command
line application. It now keeps API keys out of source code, distinguishes API
failures from actual threats, validates input, writes every result, retries
temporary failures, and has automated quality checks.

> [!IMPORTANT]
> Google Safe Browsing APIs are for non-commercial use. Google directs
> commercial use cases to its Web Risk product. Review Google's
> [Safe Browsing terms](https://developers.google.com/safe-browsing/terms)
> before using this tool.

## What the result means

The API can identify URLs that appear on Google's Safe Browsing lists. It
cannot prove that a URL is safe. For that reason, a clean lookup is reported as
`no_known_threats`, never `safe`.

| Status | Meaning |
| --- | --- |
| `unsafe` | Google returned one or more known threat matches. |
| `no_known_threats` | Google returned no known matches at lookup time. |
| `invalid_url` | The input was not an absolute HTTP or HTTPS URL. |
| `api_error` | The lookup could not be completed or the response was invalid. |

Treat `invalid_url` and `api_error` as unresolved, not clean.

## Requirements

- Python 3.11 or newer
- A Google Cloud project with the Safe Browsing API enabled
- An API key restricted to the Safe Browsing API

## Install

Clone the repository, create a virtual environment, and install the project:

```bash
python -m venv .venv
```

Activate the environment:

```bash
# macOS or Linux
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1
```

Then install:

```bash
python -m pip install --upgrade pip
python -m pip install .
```

For development, including the formatter and linter:

```bash
python -m pip install -e ".[dev]"
```

## Configure the API key

Set the key in an environment variable. Do not add it to this repository,
source code, shell history, CSV output, or screenshots.

```bash
# macOS or Linux
export GOOGLE_SAFE_BROWSING_API_KEY="your-key"

# Windows PowerShell
$env:GOOGLE_SAFE_BROWSING_API_KEY = "your-key"
```

The application sends the key in the `x-goog-api-key` request header. Follow
Google's [API key best practices](https://cloud.google.com/docs/authentication/api-keys-best-practices):

1. Restrict the key to the Safe Browsing API.
2. Add an application restriction where your environment supports one.
3. Use separate keys for separate environments.
4. Rotate a key immediately if it is exposed.

## Input

The input is a UTF-8 CSV file. The first column must contain one absolute
`http://` or `https://` URL per row:

```csv
url
https://example.com/
https://example.org/a/path
```

A first-row header named `url` or `urls` is optional. Blank rows are ignored,
fragments are removed, and duplicate normalized URLs are checked once.
Embedded usernames and passwords are rejected.

## Run

```bash
check-safe-url URLlistnodup.csv --output URLlist.csv
```

The historical entry point also remains available after installation:

```bash
python CheckSafeURL.py URLlistnodup.csv --output URLlist.csv
```

Useful options:

```text
--output PATH       Output CSV path (default: URLlist.csv)
--timeout SECONDS   Per-request timeout (default: 10)
--quiet             Hide per-URL progress
```

Run `check-safe-url --help` for the authoritative option list.

## Output

The output is replaced atomically so an interrupted run does not leave a
half-written report:

```csv
url,status,threat_types,error
https://example.com/,no_known_threats,,
https://malicious.example/,unsafe,MALWARE,
not a URL,invalid_url,,URL must not contain whitespace
```

The command uses these exit codes, which makes it suitable for scripts:

| Code | Meaning |
| ---: | --- |
| `0` | All lookups completed and no known threats were returned. |
| `2` | Configuration, input, or output error; or at least one invalid URL. |
| `3` | At least one Safe Browsing API lookup failed. |
| `4` | At least one known threat was returned. |

If more than one condition occurs, API errors take precedence, followed by
invalid input and then known threats. The CSV always contains the per-URL
details when processing begins.

## Security and privacy

- Every valid URL is sent to Google's Safe Browsing service.
- Redirect targets are not visited; this tool submits strings to the API only.
- API keys are read from the environment and are never placed in query strings.
- Requests use explicit timeouts and bounded retries for temporary failures.
- Error text is kept short and written without response bodies.

Do not use this tool as the only control protecting users from untrusted links.
Reputation data can be incomplete or change after a lookup.

## Development

Run the same checks used by continuous integration:

```bash
ruff check .
ruff format --check .
python -m unittest discover -s tests -v
```

CI tests every pull request and push to `main` on Python 3.11 and the newest
supported Python version. Dependabot checks Python packages and GitHub Actions
monthly.

See [docs/DESIGN.md](docs/DESIGN.md) for the design, failure model, and
maintenance notes.

## License

CheckSafeURL is licensed under the GNU General Public License v3.0. See
[LICENSE](LICENSE).
