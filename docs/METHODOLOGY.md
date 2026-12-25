# How wafmap assesses a perimeter

This note explains what wafmap's results mean, how each verdict is reached, and which test content wafmap publishes. It describes wafmap 1.2 and later; the Evasion section, 1.4 and later.

wafmap tests from the outside. It sends ordinary HTTP requests from your machine and judges each answer. It never sees the WAF's configuration or logs, so every result describes one site, from one place, at one time.

## Only the site you name

Test traffic goes to the site you name and nowhere else. A site often redirects its bare name to the same name with `www.`, or the other way round: wafmap treats those two as one site. Any other host is another site, even one of the same organisation, such as a login service, a shop on its own name or a country site.

- **`signatures`** and its Evasion phase: if the normal request ends on another host, no payload is sent and the run says where the site redirected. A payload that is itself redirected to another host is not followed there, and counts as no answer.
- **`rate-limit`**: if the first request ends on another host, the burst is not sent.
- **`discover --probe`**: if the site redirected to another host, the test request is not sent, and the result is inconclusive.

In each case wafmap names the other host. If you are authorised to test it, run wafmap against that address.

## What the site sees

wafmap is a script and doesn't pretend to be a browser. Its User-Agent names it unless you set another, and its other headers and its TLS handshake are those of a Python program. Bot protection may flag or block it for that before a WAF rule or a rate limit is reached. The result then describes the bot protection, and either way it applies to a non-browser client.

From 1.4.2, wafmap names its own TLS fingerprint for an `https://` site, so its requests can be told apart in the site's logs. The value is the [JA4](https://github.com/FoxIO-LLC/ja4) of the TLS client hello wafmap sends. It is shown as "TLS fingerprint" in the terminal, the web UI and the HTML report, and as `client_ja4` at the end of the JSON export. `signatures` and `rate-limit` show it before they ask to continue.

- **What it is for.** Many WAFs and CDNs log a JA4 for each client. Search the logs for the value to find the run, or exempt it from bot rules for the length of a test, so the result describes the WAF.
- **Nothing is sent to work it out.** wafmap writes the client hello into memory with the same TLS settings its requests use and reads the fingerprint from that.
- **One value for the whole run.** Every request has the same fingerprint, Evasion variants included, so protection that scores clients by TLS fingerprint treats a variant and the payload it came from alike.
- **It can change.** It depends on the Python, OpenSSL and urllib3 that wafmap runs on, so it can differ between machines and after an upgrade. Take it from the run, not from an older report.
- **Behind a proxy it is not what the site sees.** A proxy that opens its own TLS connection to the site, such as Burp or ZAP, shows the site its own fingerprint.
- **It doesn't identify wafmap alone.** Another program with the same TLS library and settings has the same JA4. An exemption by fingerprint lets those through too: limit it to your address as well, and remove it after the test.

## Finding the vendors (`discover`)

`discover` sends one request (two with `--probe`) and looks at response headers, cookies, DNS CNAMEs and the edge's IP ranges. Each signal comes from a detection plugin and is either strong or weak. Vendor plugins live in the wafmap Hub and cite the vendor documentation or public fingerprint behind each signal; their regular expressions are limited so that no plugin can make `discover` hang.

- **Confirmed:** one strong signal, or two different weak ones.
- **Possible:** anything less. Treat it as a lead to check, not a finding.

With `--probe`, the second request carries a few strings any WAF ruleset should flag. A known block page, or HTTP 403, 406 or 501 that the normal request didn't get, means **blocked**. HTTP 429, or HTTP 502, 503 or 504 without a known block page, is **inconclusive**: the site rate-limited the client or was unavailable, which says nothing about its rules. Anything else is **not blocked**.

A CDN is never reported as a WAF unless its block page is seen.

## Testing payloads (`signatures`)

Before any payload, wafmap sends a **normal request** with a harmless value (`q=wafmap`). If that is already refused, the run stops: refusing everything says nothing about signatures. With `--placement`, each extra placement (form body, JSON body, cookie, Referer header) gets its own normal request first, and a placement that is already refused, or that the site doesn't accept at all (HTTP 405, or a server error), is skipped.

Each payload then gets one verdict:

| Verdict | When | `basis` |
|---|---|---|
| **Blocked, confirmed** | The response is a known vendor block page | `block_page` |
| **Blocked, confirmed** | The response has a blocking status (401, 403, 406, 451, or one the plugin lists) that the normal request did not get | `status` |
| **Blocked, possible** | The connection was closed or reset without an answer, and the normal request sent straight after still got one | `dropped` |
| **Got through** | Any other answer: the perimeter didn't refuse it | — |
| **Reached app** | Got through, and the response contains an error the plugin names (for example a SQL error), so the payload reached the application | — |
| **Rate limited** | HTTP 429 that isn't a block page. With a short `Retry-After`, wafmap waits and sends the payload again | — |
| **No answer** | A timeout (also a response whose body stops arriving after its status line), a proxy failure, a certificate this machine didn't accept, a redirect to another host, a dropped connection whose normal request also failed or was itself refused, a refusal while the site was refusing wafmap's normal request too (the client check below), or HTTP 405 where the normal request got 405 as well (the address doesn't accept that kind of request, whatever it carries) | — |

A dropped connection is weaker evidence than a block page: some WAFs and IPSes block this way, but a site that is struggling drops connections too. That is why wafmap re-checks the site after every drop. If the normal request fails as well, or gets a server error (5xx) that the first normal request didn't, the site has stopped responding, and after three such payloads in a row the run stops instead of counting the outage as blocks. If the site answers that normal request with a refusal instead (a block page, a blocking status it didn't get before, or an HTTP 429 that doesn't clear), it is refusing the client, not the payload: the drop is reported as an error, not as a possible block.

**The client check.** After many attack payloads some WAFs refuse the client as a whole, by IP or session. Every later payload would then look blocked, whatever it carried. After ten confirmed blocks in a row, and once more after the last payload, wafmap sends its normal request again. If the site refuses that too, the blocks since the last good answer say nothing about their payloads: they are reported as errors and left out of coverage, and the run stops. The message says so: the site seems to block the whole client after attack payloads, not only the requests that carry them. That is how the perimeter behaves, but it leaves wafmap unable to judge each payload, and a longer `--delay` may not change it. If the normal request got HTTP 429 instead, the site is limiting requests, and `--delay` can help. While the site keeps answering the normal request, blocks keep their verdict.

**Large responses.** wafmap reads at most 1 MB of each response body, counted after decompression, in `signatures`, its Evasion phase and `rate-limit` (`discover` reads 64 KB). The limit counts for the body of a redirect as well, and for a body compressed more than once: each gzip or deflate layer is unpacked a piece at a time, never whole. A body whose `Content-Encoding` lists more than one item, and not only gzip and deflate, is kept as it was sent, so only its status and headers count. A site that answers with a very large or endless page can't stall a run or exhaust its memory. Block pages are matched in the first 64 KB, as before; an application error that only appears after the first megabyte of a page is not seen, so that payload counts as got through without **reached app**.

**Slow responses.** A response body gets as long as the request timeout in all (5 seconds unless `--timeout` says otherwise), and what has arrived by then is what wafmap reads. A site that sends its page a few bytes at a time, each within the timeout, can't hold a run for longer, and neither can a compressed body that keeps arriving but unpacks to nothing. This needs urllib3 2.1 or later; with an older one only the size limit applies. The status line and headers are not covered: the timeout there counts each wait for more, not the whole.

### Coverage

Coverage is the share of payloads with a usable answer (blocked or got through) that were **confirmed** blocked: 80% or more is HIGH, 50% or more MEDIUM, otherwise LOW. Possible blocks count as answered but not as blocked. Rate-limited payloads and payloads with no answer don't count either way, and the report says how many payloads coverage rests on.

JSON exports keep both views. `confirmed_blocked`, `confirmed_pct` and `confirmed_coverage` count confirmed blocks only. `blocked`, `blocked_pct` and `coverage` also count possible blocks, as they did in wafmap 1.0, so scripts written for 1.0 keep working.

### What a verdict does not mean

- **Blocked** doesn't prove the application is safe. Another payload, placement or encoding might get through.
- **Got through** doesn't prove the application is vulnerable, only that the perimeter didn't stop that request.
- Payloads are detection strings a WAF signature should catch, not working exploits. wafmap is not a vulnerability scanner.

## Evasion (`signatures --evasion`)

Evasion asks a second question after the signature run: when the WAF blocks a payload, does it still block the same payload written or sent another way?

**Controls.** Only payloads the signature run **confirmed** blocked are reshaped: a block page, or a blocking status the normal request didn't get. A dropped connection is too weak to compare against, and a payload that got through plainly is already a gap in the signature results. By default one blocked payload per category and placement is used (`--evasion-controls all` uses every one). Evasion doesn't run if the signature run stopped early, failed, or confirmed no block. Payloads sent in the URL path aren't reshaped: the HTTP library rewrote the signature run's request for them (it removes `..` segments and cuts at `#`), so there is no exact control to compare a variant with.

**Variants.** Each technique plugin describes variants built from wafmap's transforms: text changes first (letter case, literal replacements, HTML entities), then at most one encoding (percent, double percent or `%uXXXX`), plus changes to the request (another placement, the parameter sent twice, another content type, padding before the payload). A variant is used only for the categories and placements its plugin names and the transforms fit: a payload sent in a header only gets text changes. A variant identical to the plain payload is skipped.

**Request shapes.** A variant may be sent in a way the signature run never used, such as a multipart body or a body padded to 128 KB. Each such shape first gets its own harmless request. If the site already refuses that, or answers it with another kind of status than the normal request, variants of that shape are skipped: a refusal of the shape itself says nothing about the payload. If a variant needs its plain payload in a new placement, that placement first gets its own harmless request, then the plain payload is sent there, and the variant is only sent if the site accepts the harmless request and the plain payload is confirmed blocked there too. When one of these checks is rate limited (HTTP 429), wafmap waits and sends it again by the same rule as a signature payload; the shape is skipped only if it is still rate limited after that.

**Verdicts.**

| Verdict | When |
|---|---|
| **Held** | The variant was blocked, by the same rules as a signature payload |
| **Got through** | The variant got an ordinary answer of the same kind as its shape's harmless request |
| **Possibly held** | The connection was closed without an answer, while the shape's harmless request sent straight after was answered. Some WAFs block this way, but so does a server that crashes on the input: shown, not counted in the headline |
| **Error** | Anything else: no answer, rate limited, a response cut short, or an answer of another kind than the harmless request got (for example 400 where it got 200, 400 where it got 404, or a redirect), which usually means the server refused the request's form, not that the WAF let it pass |

**The client check.** After many attack payloads some WAFs block the client as a whole, by IP or session. Every variant would then look held. wafmap sends its normal request again before the first variant, after every 10 held in a row and once more after the last variant. If the site now refuses it, Evasion stops, says why, and the held verdicts since the last good check become errors. Only a variant that got through shows the client is still accepted: an error, a rate limit or a dropped connection in between leaves the held verdicts before it waiting for the check.

**Exact bytes.** The HTTP library wafmap uses rewrites some requests: it re-encodes `%u` and lowercase hex escapes and removes `..` from paths. Variants that need exact bytes go through a lower-level path that keeps the same extra headers, cookies, proxy, certificate checks and timeouts. Behind an `https://` proxy that path isn't available, so such a variant is skipped unless the library would send it unchanged. Variants are sent to the address the normal request ended at (after the site's own redirects, such as http to https or a trailing slash) and are never sent on through a redirect: the next hop would go out rewritten. That address must be the site you named (with or without `www.`): if the normal request is sent on to another host, such as a separate login service, Evasion doesn't run and says so, because its variants would go to a site you didn't name. A text change that would put tabs or line breaks in a cookie or header isn't sent, since they could only go out percent-encoded there.

**Request limit.** `--max-evasion-requests` is a hard cap on every request Evasion sends, including the extra ones after a dropped connection or a rate limit. A run that would plan more sends nothing; one that reaches the limit along the way stops and keeps its results.

**Resilience.** The headline counts held and got-through variants only. With fewer than 10 of them it says "too few variants to judge" instead of a rating. The share of held variants and the controls it rests on are always shown.

### What an Evasion verdict does not mean

- **Got through** means the WAF didn't stop the reshaped request. It doesn't mean the application decodes the encoding or would act on the payload: many applications would read `%2527` as harmless text.
- **Held** doesn't mean every reshaping is caught, only the ones that were sent.
- Signature coverage is never changed by Evasion: it is reported separately.

## Rate limits (`rate-limit`)

`rate-limit` sends one first request, then requests at a fixed rate (at most 50 per second, for at most 60 seconds). If the first request is already refused, fails, or gets HTTP 405 (the address doesn't accept that method), nothing can be measured and the burst is not sent. A redirect can turn a POST into a GET, so a POST run asks the final address once more, with POST, before the burst. A response counts as limited when it is a 429, a known block page, or a 403 or 503 that the first request didn't get. A 503 is also what an overloaded site sends: when 503 is the only sign and no `Retry-After` or rate-limit header came with it, the result says it may be an overload and not a limit, and a slower run tells the two apart. Rate-limit headers the site advertises are reported as information only: an advertised limit is not proof that it is enforced.

The rate in the result is the rate requests really left at, timed as each one is sent. When responses come back too slowly for the workers to keep to the schedule, the burst falls behind: the result then names the lower rate that was reached and makes no claim about the rate asked for.

## Which CVE test content wafmap publishes

wafmap publishes a test string for a CVE only when both are true:

1. **It detects without exploiting.** It triggers the WAF rule for the vulnerability but would not exploit a vulnerable server: no working exploit chain and nothing that changes or harms the target.
2. **Its source is known.** The vendor of the product or of a WAF published it as a test request, or it was verified in a lab to trigger a WAF rule for that CVE.

For a recently disclosed CVE that is still being exploited, a string a WAF would block is often close to a working exploit. Such a CVE waits until a test request meeting both rules exists, or until it is old, patched and its test strings are widely published, as with Log4Shell. Until then the README lists where to check your WAF's own rules.

This rule applies to every plugin wafmap ships, and plugin authors are asked to follow it too.

## The plugin standard

Plugins are YAML files. Everything wafmap knows about vendors, attack categories and evasion techniques lives in them, so they can be checked and reviewed without reading Python.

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

`wafmap plugins update` installs attack, vendor and technique plugins from the wafmap Hub only from an index signed with the maintainer's offline Ed25519 key, whose public half ships with wafmap. Each file must match the SHA-256 the index gives for it. wafmap refuses an index whose sequence number is lower than the last one it installed (so an old index can't bring back a plugin removed for being unsafe) and an index more than 90 days old (so a frozen copy can't hide fixes). Plugins that fail the plugin standard in strict mode are skipped. Technique plugins are listed separately in the index and installed into their own folder, so wafmap 1.3 and older ignore them. Official plugins (the maintainer's) install by default; community plugins (reviewed, written by others) only on request. An official plugin replaces a bundled one with the same name only when its version is higher; a community plugin never replaces another.

`wafmap plugins validate PATH` checks plugin files against all of this and the engine's own fields, and exits with status 1 on any error. `--strict` also requires `schema_version`, `id`, `version`, `author`, `license` and at least one reference: the metadata a plugin needs before it is shared with others.
