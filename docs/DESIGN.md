# Design and maintenance notes

## Purpose

CheckSafeURL is deliberately a batch lookup tool, not a browser, crawler,
content scanner, or guarantee of safety. Its job is to:

1. read URL strings from the first column of a CSV file;
2. validate and normalize those strings conservatively;
3. query the Google Safe Browsing URL search endpoint;
4. preserve the distinction between a threat, a clean lookup, bad input, and
   an operational failure; and
5. produce a complete, machine-readable report.

That narrow scope keeps the security boundary understandable and the command
useful in both interactive and automated workflows.

## API selection

The implementation uses Google Safe Browsing v5:

```text
GET https://safebrowsing.googleapis.com/v5/urls:search
```

The API key is sent in the `x-goog-api-key` header. A URL is sent as the
repeated `urls` query parameter. The client currently sends one URL per request
so that every response maps unambiguously to exactly one input row.

The endpoint can accept batches, but batching introduces result-to-input
mapping and partial-failure concerns. For a utility intended for modest CSV
files, simple attribution is worth the extra request overhead. If batching is
added later, its mapping behavior must be covered by tests before release.

Relevant upstream references:

- [Safe Browsing v5 URL search](https://developers.google.com/safe-browsing/reference/rest/v5/urls/search)
- [Safe Browsing API overview](https://developers.google.com/safe-browsing)
- [Google API key best practices](https://cloud.google.com/docs/authentication/api-keys-best-practices)

## Data flow

```text
CSV first column
      |
      v
validate + remove fragments + deduplicate
      |
      +---- invalid --------------------> invalid_url
      |
      v
Safe Browsing v5 lookup
      |
      +---- matches --------------------> unsafe
      |
      +---- no matches -----------------> no_known_threats
      |
      +---- transport/HTTP/schema error -> api_error
      |
      v
atomic CSV replacement + summary + exit code
```

## Input rules

Validation intentionally accepts only absolute HTTP and HTTPS URLs.

- A host is required.
- Raw whitespace is rejected.
- URL fragments are removed because they are not sent in HTTP requests.
- Embedded credentials are rejected to prevent secrets appearing in output or
  operational logs.
- Invalid ports are rejected.
- Duplicate normalized URLs are removed while retaining the first occurrence.
- A UTF-8 byte-order mark and an optional `url` or `urls` header are accepted.

Normalization is intentionally limited. Google applies its own URL
canonicalization rules, so the client does not rewrite paths, query strings,
internationalized hostnames, or default ports in ways that might change the
submitted resource.

## Result semantics

`no_known_threats` is precise: the service returned no threat match at the
time of the request. It is not a security verdict. A new or narrowly targeted
malicious page may not be present on a reputation list.

`api_error` is separate from `unsafe`. A network outage, rejected API key, rate
limit, or malformed service response says nothing about the reputation of the
URL. The original proof of concept conflated those states, which could lead to
incorrect decisions.

The service response body is validated before it is trusted. `threats` must be
a list and every reported threat type must be a string.

## Network behavior

The client uses one reusable `requests.Session`, which enables connection
pooling. It applies:

- an explicit connect/read timeout supplied by the user;
- three bounded retries for connection failures and the HTTP statuses 429,
  500, 502, 503, and 504;
- exponential backoff;
- `Retry-After` handling;
- a descriptive user agent; and
- the API key in a request header rather than the URL.

Other 4xx responses are not retried because they normally require a
configuration or request change.

## Output safety

Results are written to a temporary file in the output directory, flushed to
disk, and then moved over the destination with `os.replace`. The previous
report therefore remains intact if the program is interrupted before the new
report is complete.

The report has a stable four-column schema:

```text
url,status,threat_types,error
```

Threat types are sorted and joined with semicolons. Errors are collapsed to a
single line and capped in length. Service response bodies are not copied into
the report because they could be large or reveal operational details.

## Exit-code precedence

The most operationally urgent result determines the exit code:

1. API failure (`3`)
2. invalid input/configuration/output (`2`)
3. known threat (`4`)
4. success (`0`)

Consumers should always inspect the CSV rather than assuming that one process
code describes every row.

## Compatibility

`CheckSafeURL.py` remains as a thin wrapper for users familiar with the
historical filename. The implementation lives in the installable
`check_safe_url` package, and the preferred entry point is `check-safe-url`.
Keeping logic out of the wrapper prevents the package and script from
diverging.

## Testing strategy

Unit tests do not call Google or require a real API key. Fake sessions verify:

- request method, endpoint, timeout, query parameters, and API-key header;
- threat and no-threat response mapping;
- malformed response handling;
- URL validation and CSV parsing;
- atomic report schema; and
- command exit codes.

This makes pull-request CI deterministic and avoids sending test data to an
external service.

## Updating dependencies

Dependabot opens monthly update pull requests. Before merging one:

1. read the upstream release notes;
2. confirm Python 3.11 remains supported;
3. run formatting, linting, and unit tests locally;
4. review changes to URL, TLS, proxy, retry, and certificate behavior with
   extra care; and
5. let both Python-version CI jobs pass.

Major dependency or API-version upgrades should include an entry here
describing any changed security or result semantics.
