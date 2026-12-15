# How wafmap assesses a perimeter

This note explains what wafmap's results mean, how each verdict is reached, and which test content wafmap publishes. It describes wafmap 1.2 and later.

wafmap tests from the outside. It sends ordinary HTTP requests from your machine and judges each answer. It never sees the WAF's configuration or logs, so every result describes one site, from one place, at one time.

## Finding the vendors (`discover`)

`discover` sends one request (two with `--probe`) and looks at response headers, cookies, DNS CNAMEs and the edge's IP ranges. Each signal comes from a detection plugin and is either strong or weak. Vendor plugins live in the wafmap Hub and cite the vendor documentation or public fingerprint behind each signal; their regular expressions are limited so that no plugin can make `discover` hang.

- **Confirmed:** one strong signal, or two different weak ones.
- **Possible:** anything less. Treat it as a lead to check, not a finding.

A CDN is never reported as a WAF unless its block page is seen.

## Testing payloads (`signatures`)

Before any payload, wafmap sends a **normal request** with a harmless value (`q=wafmap`). If that is already refused, the run stops: refusing everything says nothing about signatures. With `--placement`, each extra placement (form body, JSON body, cookie, Referer header) gets its own normal request first, and a placement that is already refused is skipped.

Each payload then gets one verdict:

| Verdict | When | `basis` |
|---|---|---|
| **Blocked, confirmed** | The response is a known vendor block page | `block_page` |
| **Blocked, confirmed** | The response has a blocking status (401, 403, 406, 451, or one the plugin lists) that the normal request did not get | `status` |
| **Blocked, possible** | The connection was closed or reset without an answer, and the normal request sent straight after still got one | `dropped` |
| **Got through** | Any other answer: the perimeter didn't refuse it | — |
| **Reached app** | Got through, and the response contains an error the plugin names (for example a SQL error), so the payload reached the application | — |
| **Rate limited** | HTTP 429 that isn't a block page. With a short `Retry-After`, wafmap waits and sends the payload again | — |
| **No answer** | A timeout, a proxy failure, a redirect to another site, or a dropped connection whose normal request also failed | — |

A dropped connection is weaker evidence than a block page: some WAFs and IPSes block this way, but a site that is struggling drops connections too. That is why wafmap re-checks the site after every drop. If the normal request fails as well, or gets a server error (5xx) that the first normal request didn't, the site has stopped responding, and after three such payloads in a row the run stops instead of counting the outage as blocks.

### Coverage

Coverage is the share of payloads with a usable answer (blocked or got through) that were **confirmed** blocked: 80% or more is HIGH, 50% or more MEDIUM, otherwise LOW. Possible blocks count as answered but not as blocked. Rate-limited payloads and payloads with no answer don't count either way, and the report says how many payloads coverage rests on.

JSON exports keep both views. `confirmed_blocked`, `confirmed_pct` and `confirmed_coverage` count confirmed blocks only. `blocked`, `blocked_pct` and `coverage` also count possible blocks, as they did in wafmap 1.0, so scripts written for 1.0 keep working.

### What a verdict does not mean

- **Blocked** doesn't prove the application is safe. Another payload, placement or encoding might get through.
- **Got through** doesn't prove the application is vulnerable, only that the perimeter didn't stop that request.
- Payloads are detection strings a WAF signature should catch, not working exploits. wafmap is not a vulnerability scanner.

## Rate limits (`rate-limit`)

`rate-limit` sends one first request, then requests at a fixed rate (at most 50 per second, for at most 60 seconds). A response counts as limited when it is a 429, a known block page, or a 403 or 503 that the first request didn't get. Rate-limit headers the site advertises are reported as information only: an advertised limit is not proof that it is enforced.

## Which CVE test content wafmap publishes

wafmap publishes a test string for a CVE only when both are true:

1. **It detects without exploiting.** It triggers the WAF rule for the vulnerability but would not exploit a vulnerable server: no working exploit chain and nothing that changes or harms the target.
2. **Its source is known.** The vendor of the product or of a WAF published it as a test request, or it was verified in a lab to trigger a WAF rule for that CVE.

For a recently disclosed CVE that is still being exploited, a string a WAF would block is often close to a working exploit. Such a CVE waits until a test request meeting both rules exists, or until it is old, patched and its test strings are widely published, as with Log4Shell. Until then the README lists where to check your WAF's own rules.

This rule applies to every plugin wafmap ships, and plugin authors are asked to follow it too.

## The plugin standard

Plugins are YAML files. Everything wafmap knows about vendors and attack categories lives in them, so they can be checked and reviewed without reading Python.

Plugin standard version 1 adds optional metadata to any plugin:

| Field | Format | Meaning |
|---|---|---|
| `schema_version` | `"1"` (quoted) | The plugin standard the file follows |
| `id` | 2-64 lowercase letters, digits and hyphens | A stable identifier; defaults to the name in lower case |
| `version` | `"1.2.0"` ([SemVer](https://semver.org/)) | Bumped whenever the content changes |
| `author` | Name or GitHub handle | Who wrote it |
| `license` | SPDX identifier, e.g. `"Apache-2.0"` | The plugin's licence |
| `references` | List of `https://` links | Sources for the payloads or signals |
| `min_wafmap_version` | `"1.1.0"` | The oldest wafmap the plugin works with |
| `tags` | List of short lowercase words | For searching and grouping |

The rules that keep old and new plugins working together:

- **All metadata is optional.** Plugins without it load exactly as before.
- **Unknown fields are always allowed**, so a plugin written for a newer wafmap still loads in an older one.
- **Malformed metadata is ignored with a warning**, and the plugin still runs.
- **A plugin for a newer standard or a newer wafmap is skipped with a warning** (`schema_version` above 1, or `min_wafmap_version` above the running version), rather than half-run.
- **Two plugins with the same name or `id` both load**, with a warning, because `--only` and reports can't tell them apart.
- Results and JSON exports carry each payload's plugin `id`, `version` and source (`bundled`, `official`, `community` or `local`), and the sequence number of the signed index downloaded plugins came from, so a result can be traced to the exact plugin that produced it.

### Downloaded plugins

`wafmap plugins update` installs attack and vendor plugins from the wafmap Hub only from an index signed with the maintainer's offline Ed25519 key, whose public half ships with wafmap. Each file must match the SHA-256 the index gives for it. wafmap refuses an index whose sequence number is lower than the last one it installed (so an old index can't bring back a plugin removed for being unsafe) and an index more than 90 days old (so a frozen copy can't hide fixes). Plugins that fail the plugin standard in strict mode are skipped. Official plugins (the maintainer's) install by default; community plugins (reviewed, written by others) only on request. An official plugin replaces a bundled one with the same name only when its version is higher; a community plugin never replaces another.

`wafmap plugins validate PATH` checks plugin files against all of this and the engine's own fields, and exits with status 1 on any error. `--strict` also requires `schema_version`, `id`, `version`, `author`, `license` and at least one reference: the metadata a plugin needs before it is shared with others.
