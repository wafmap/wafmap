<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wafmap/wafmap/main/assets/dark/wafmap-logo.svg">
    <img src="https://raw.githubusercontent.com/wafmap/wafmap/main/assets/light/wafmap-logo.svg" alt="wafmap" width="480">
  </picture>
</h1>

[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: FSL-1.1-ALv2](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue.svg)](https://fsl.software/)

**Check what your web perimeter actually enforces.**

You have a CDN, a WAF, maybe bot protection. wafmap shows you, from the outside, what they really do: which vendors are in front of a site, which attack payloads they stop and which get through, and whether rate limits kick in. It shows the evidence behind every result and says plainly when a result is uncertain.

**Discover. Assess. Validate.** Vendor-independent and run from your own machine, in the terminal or your browser.

- [How it works](#how-it-works)
- [Why wafmap](#why-wafmap)
- [Install](#install)
- [Quick start](#quick-start)
- [Commands](#commands)
- [Reading the results](#reading-the-results)
- [Web interface](#web-interface)
- [Writing plugins](#writing-plugins)
- [Development](#development)
- [License](#license)

> [!IMPORTANT]
> `signatures`, `rate-limit` and `discover --probe` send attack strings or bursts of traffic. Only run them against sites you own or have written permission to test.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wafmap/wafmap/main/assets/dark/how-it-works.svg">
  <img src="https://raw.githubusercontent.com/wafmap/wafmap/main/assets/light/how-it-works.svg" alt="How wafmap works: discover names the vendors, signatures shows which attack payloads get past the WAF and, with --evasion, whether it still holds against reshaped ones, rate-limit shows when the site starts limiting" width="880">
</picture>

## Why wafmap

A WAF that is deployed isn't necessarily a WAF that blocks. Rules get switched to log-only, new endpoints sit behind a different edge, and a body format slips past checks the query string gets. wafmap gives you a quick, repeatable way to see what is actually enforced, without access to the WAF's settings.

| Principle | In practice |
|---|---|
| **Vendor-independent** | The same tests and the same verdicts whichever CDN or WAF is in front. wafmap isn't affiliated with any vendor it detects. |
| **Evidence, not guesses** | Each vendor is *confirmed* or only *possible*, and `-v` shows the headers, cookies, DNS or IP ranges behind it. Each payload result records the HTTP status and the reason for its verdict. |
| **Honest about uncertainty** | Inconclusive results are reported as inconclusive. A payload that reached the app is flagged separately from one that got through. A dropped connection is re-checked and counts only as a possible block. |
| **Outside-in and lightweight** | It runs from your machine and sends ordinary HTTP requests. No agent, no account, no access to the site's configuration. |
| **Repeatable** | The same plugins every run, JSON and HTML reports, and `-y` for scripts, so you can compare before and after a change. |
| **Safe by design** | It asks you to confirm you're authorised, never sends a payload on to another site, caps rate-limit tests, and leaves out test strings for CVEs that are still being exploited. |

### What wafmap is not

- **Not a vulnerability scanner.** It checks what your perimeter blocks, not whether the application behind it is vulnerable. Use a scanner or a penetration test for that.
- **Not an exploitation tool.** Payloads are detection strings a WAF signature should catch, not working exploits.
- **Not a replacement for your vendor's own testing.** It shows what reaches the site from the outside, which complements the vendor's rule and log views.

## Install

Requires Python 3.11 or later; 3.12 or newer is recommended. Tested on 3.11 to 3.14.

```bash
pipx install wafmap
```

No pipx? `pip install wafmap` works too, ideally inside a virtual environment.

What changed in each version is in the [release notes](https://github.com/wafmap/wafmap/releases).

### Docker

No Python needed. Each release is published to GitHub Container Registry, for Intel and ARM machines:

```bash
docker pull ghcr.io/wafmap/wafmap
```

Everything after the image name goes to `wafmap`:

```bash
docker run --rm -it ghcr.io/wafmap/wafmap discover testme.wafmap.com
```

To keep a report, mount a folder on `/work`. On Linux, also add `--user "$(id -u):$(id -g)"` so the container can write the file and it belongs to you:

```bash
docker run --rm -it -v "$PWD:/work" ghcr.io/wafmap/wafmap signatures testme.wafmap.com --html report.html
```

For the web interface, run `gui`, then open the address it prints. That address includes an access token, which is the login:

```bash
docker run --rm -it -p 127.0.0.1:8000:8000 ghcr.io/wafmap/wafmap gui
```

Keep the `127.0.0.1:` in `-p`, so only your own machine can reach the web UI.

To use attack plugins of your own, mount their folder and point `WAFMAP_PLUGINS` at it: add `-v ~/my-plugins:/plugins:ro -e WAFMAP_PLUGINS=/plugins` to either command.

To build the image yourself, run `docker build -t wafmap .` in a clone of this repository, then use `wafmap` in place of `ghcr.io/wafmap/wafmap`.

## Quick start

```bash
wafmap discover testme.wafmap.com             # which CDN, WAF and bot protection is in front
wafmap discover testme.wafmap.com --probe     # ...and does a WAF block a test request?
wafmap discover -i sites.txt --csv sites.csv  # the same for a list of sites, one row each
wafmap signatures testme.wafmap.com           # which attack payloads get through
wafmap rate-limit testme.wafmap.com --rps 20  # does the site rate-limit 20 requests per second?
```

Every command has a short alias: `d`, `sig` and `rl`.

## Commands

| Command | What it does | Requests sent |
|---|---|---|
| `discover` | Identifies vendors from response headers, cookies, DNS and IP ranges. Each vendor is graded *confirmed* or *possible*. | 1 (2 with `--probe`) |
| `signatures` | Sends each attack payload and reports **blocked**, **got through** or **reached app** (the app returned an error, so it may be vulnerable). A connection the site closes without answering counts as possibly blocked, since some WAFs block by dropping, but only if the site still answers a normal request straight after. If the site rate-limits and says how long to wait, wafmap waits and sends the payload again. A payload is never sent on to another site: wafmap follows a redirect only to the hosts the site's normal request was redirected to, and reports any other redirect as an error. | One per payload |
| `rate-limit` | Sends requests at a fixed rate and reports when, if ever, the site starts limiting them, with an estimated limit such as "about 5 requests per 10 s". A run at `--rps 1` shows whether the site counts over a longer period. Capped at 50 per second and 60 seconds. | rps × window |
| `plugins update` | Downloads the latest signed attack, vendor and technique plugins from the [wafmap Hub](https://hub.wafmap.com). See [Updating plugins](#updating-plugins). | One per plugin file, to hub.wafmap.com only |
| `plugins list` | Lists every attack, vendor and technique plugin wafmap would load, with its version and where it comes from. | None |
| `plugins validate` | Checks plugin files against the [plugin standard](#plugin-metadata) and reports every problem. | None |

<!-- vendors:start (generated from wafmap/plugins/detection; tests/test_discovery.py checks it) -->
<details>
<summary><b>Detected vendors (51)</b>: CDNs, WAFs, bot protection and other infrastructure</summary>

| Type | Vendors |
|---|---|
| CDN / edge | Akamai, Alibaba Cloud CDN, AWS CloudFront, Azure Front Door, BunnyCDN, CacheFly, CDN77, ChinaCache, Cloudflare, DDoS-Guard, Fastly, Gcore, KeyCDN, Link11 Secure CDN, Netlify, Qrator Labs, QUIC.cloud, Tencent EdgeOne, Vercel |
| WAF | Alibaba Cloud WAF, AWS WAF, Barracuda WAF, Comodo WAF, F5 BIG-IP ASM, Fortinet FortiWeb, Huawei Cloud WAF, Imperva, Link11 WAAP, ModSecurity, NetScaler Web App Firewall, NSFOCUS WAF, Oracle WAF, Radware, SiteLock, Sucuri, Wallarm, Wordfence |
| Bot protection | Akamai Bot Manager, DataDome, HUMAN (PerimeterX), Kasada |
| Other infrastructure | Amazon API Gateway, AWS Elastic Load Balancing, Azure Application Gateway, F5 BIG-IP, F5 Distributed Cloud, Fly.io, Google Cloud Load Balancing, NetScaler ADC, SonicWall, Varnish |

Alibaba Cloud WAF, Imperva and Sucuri are cloud WAFs that are also the site's edge, so wafmap lists them under both.

</details>
<!-- vendors:end -->

Useful options:

| Option | Works with | Effect |
|---|---|---|
| `-v` | `discover`, `signatures` | Show the evidence or the HTTP status behind each result |
| `-d` | `discover` | Show raw headers, cookies, DNS answers and the probe's response |
| `-p` | `discover` | Send one test request to see whether a WAF blocks it |
| `-i FILE` | `discover` | Check every site in FILE (one per line, `#` for comments, `-` for standard input), one row per site. Passive only, so no `--probe` |
| `-u random` | `discover`, `signatures` | Send a real browser User-Agent instead of the default, which names wafmap, its version and its website (`wafmap/1.4.4 (https://wafmap.com)`) |
| `--only SQL_Injection,XSS_INLINE` | `signatures` | Run only these attack categories |
| `--delay 2` | `signatures` | Pause 2 s between payloads, for sites that rate-limit |
| `--source bundled` | `signatures`, `plugins list` | Use only the plugins that came with this wafmap version (and `--plugins` folders), not downloaded ones, so a run matches anyone else's on the same version |
| `--plugins DIR` | `signatures` | Also load attack plugins from your own folder, such as private ones you keep outside wafmap. For the web UI, `wafmap-gui --plugins DIR` or the `WAFMAP_PLUGINS` setting |
| `--evasion` | `signatures` | After the signature test, also send encoded and reshaped versions of the payloads the WAF blocked, and report which ones it still holds. See [Evasion](#evasion) |
| `--placement all` | `signatures` | Send each payload in the query string, a form body, a JSON body, a cookie and the Referer header (or a list such as `query,json`), and compare how much each one blocks. WAFs often check JSON bodies and cookies less closely |
| `--rps 20 --window 10` | `rate-limit` | 20 requests per second for 10 seconds |
| `-H 'Authorization: Bearer …'` | all | Add a header to every request (repeat for more), for pages behind a login |
| `--cookie 'session=…; theme=dark'` | all | Send these cookies with every request |
| `--proxy http://127.0.0.1:8080` | all | Send requests through an HTTP proxy such as Burp or ZAP |
| `--json FILE`, `--html FILE` | all | Save the results as JSON or an HTML report |
| `--csv FILE` | `discover` | Save one row per site as CSV, for spreadsheets |
| `-y`, `--yes` | `signatures`, `rate-limit` | Skip the confirmation prompt (for scripts) |

Run `wafmap COMMAND -h` for every option.

Ctrl-C during `signatures` or `rate-limit` stops the run after the request in flight and still shows and saves what was found; a second Ctrl-C aborts.

Extra headers and cookies go only to the site you named, on its own port: its host, or the same name with or without `www.`, which wafmap tests as one site. A redirect or request anywhere else goes without them. Reports and exports list their names, never their values. If the site sends a value back (a session cookie it sets again, a token a page echoes), wafmap replaces it with `(not shown)`: every cookie value, and the value of a header whose name says it is a credential (a name containing `auth`, `token`, `key`, `secret`, `session`, `password` or `credential`), when it is 8 characters or longer, also when it comes back percent-encoded, decoded, HTML- or JSON-escaped, as base64 or in other capitals. The value of any other extra header is not treated as a secret and is shown if the site echoes it. A password written into the target URL is left out, and so is a token written as its user name; the Basic credentials made from them are replaced too. The web UI has the same three fields under Request options. To see HTTPS traffic in an intercepting proxy, trust its certificate: `export REQUESTS_CA_BUNDLE=/path/to/proxy-ca.pem`. Inside Docker, `127.0.0.1` is the container itself: reach a proxy on your machine at `host.docker.internal`.

### Evasion

A WAF that blocks `' OR '1'='1' -- ` may let the same text through once it is encoded or sent in a differently built request. `--evasion` tests that, after the usual signature run:

```bash
wafmap signatures https://example.com --evasion
wafmap signatures https://example.com --evasion --techniques encoding --placement all
```

- **Only blocked payloads are reshaped.** Each payload the WAF confirmed blocking (a block page, or a blocking status the normal request didn't get) is sent again in reshaped versions, and each version is reported as **held** (still blocked) or **got through**. A payload that got through plainly is already a gap in the signature results.
- **Three kinds of technique** come with wafmap: encoding (every character percent-encoded, double percent-encoding, `%uXXXX`), rewriting (letter case, SQL comments or other whitespace in place of spaces, HTML entities for XSS) and request shape (the parameter sent twice, a body labelled with another content type, a multipart field, and padding before the payload to find how much of a body the WAF inspects).
- **Options:** `--techniques` picks techniques by id or family (`encoding`, `syntax`, `request`); `--evasion-controls all` reshapes every blocked payload instead of the first per category and placement; `--max-evasion-requests` caps the extra requests (500 by default, at most 2,000). The planned maximum is shown before the run, with a warning if it is over the limit. If Evasion would need more, it sends nothing and the signature results still stand; the limit is never passed, so a run that needs extra requests along the way (after a dropped connection or a rate limit) stops at it and keeps what it has.
- **Its own results.** The terminal, the HTML report and the web interface show an Evasion section with its own headline, such as "Held against 26 of 28 variants (from 2 blocked payloads)". JSON exports gain a top-level `evasion` object. Signature coverage and every existing field stay as they are, and without `--evasion` nothing changes.
- **Sent exactly as shown.** Where the HTTP library would change a variant's bytes, wafmap sends it through a lower-level path that still applies `-H`, `--cookie`, `--proxy` and certificate checks, or skips it and says why. Variants go straight to the address the site's normal request ended at, and never on through a redirect. Payloads sent in the URL path aren't reshaped.
- **Uncertain answers aren't counted.** A variant whose connection was dropped is shown as **possibly held** and left out of the headline; one the site answered with another status than its harmless request (a redirect, or 400 where it got 404) is an error.
- **wafmap checks that it isn't blocked itself.** After many attack payloads some WAFs block the client outright, which would make every variant look held. wafmap sends its normal request again before the first variant, after every 10 held in a row and once more at the end, and turns those held results into errors if the site refuses it.

In the web interface, tick **Evasion** when you set up the Signature gaps test. Techniques are plugins too: see [Technique plugin](#technique-plugin).

### Updating plugins

wafmap comes with its plugins and works offline. `wafmap plugins update` adds newer ones from the [wafmap Hub](https://hub.wafmap.com) between releases:

```bash
wafmap plugins update               # the maintainer's official plugins
wafmap plugins update --community   # also community plugins (reviewed, written by others); remembered
wafmap plugins update --check       # only say what would change
wafmap plugins list                 # every plugin, its version and source: bundled, official, community or local
wafmap plugins reset                # remove downloaded plugins
```

- **Only when you ask.** Nothing else contacts the Hub, and nothing updates during a test. On an interactive run, wafmap prints one line when plugins were never updated or are over 30 days old (`WAFMAP_NO_UPDATE_HINT=1` hides it; it never shows in scripts or CI).
- **Signed.** wafmap installs a plugin only from an index signed by the maintainer and only if the file matches it. It refuses an index that is unsigned, older than the one it last installed, or more than 90 days old, and checks every plugin against the plugin standard before using it. Then nothing changes.
- **Next to the bundled plugins, never over them.** Downloads go to a folder of your own (`~/.local/share/wafmap` on Linux, `~/Library/Application Support/wafmap` on macOS, `%LOCALAPPDATA%\wafmap` on Windows, or `WAFMAP_DATA_DIR`). An official plugin replaces a bundled one only when it is a newer version of it; a community plugin never does.
- **Traceable.** Results and exports record each plugin's source and version, and which signed index the downloads came from. `--source bundled` runs only the plugins that came with your wafmap version.
- **No internet?** Copy `index.json`, `index.json.sig` and the `plugins/` folder from hub.wafmap.com to the computer and run `wafmap plugins update --from DIR`. With a proxy: `--proxy URL`. In Docker, keep the folder in a volume: `-v wafmap-data:/data -e WAFMAP_DATA_DIR=/data`.

### Checking coverage for recent CVEs

`signatures` doesn't test CVEs that were disclosed recently and are still being exploited, such as PHP2Shell and NemesIIS: a test string a WAF would block for them is close to a working exploit. Check your WAF's own rules for them instead. As of December 2026:

| Vulnerability | Where to check your WAF | The fix |
|---|---|---|
| PHP2Shell (CVE-2026-109618, CVE-2026-109619) | Cloudflare: the "PHP Remote Code Execution Attack (CVE-2026-109618, CVE-2026-109619)" rules in the Free and Managed Rulesets ([Cloudflare](https://blog.cloudflare.com/php-vulnerabilities-waf-protection/)). Other WAFs: the vendor's ruleset changelog or support. | Update PHP to 8.5.12, 8.4.27, 8.3.36 or 8.2.35 |
| NemesIIS (CVE-2026-142748) | Akamai: rule 3000993 ([Akamai](https://www.akamai.com/blog/security-research/cve-2026-142748-unauthenticated-rce-nemesiis)). Azure WAF: the custom rule in Microsoft's advisory. Other WAFs: the vendor's ruleset changelog or support. | Install Microsoft's 8 December 2026 update. Classic ASP.NET on .NET Framework is affected, ASP.NET Core is not |

A WAF rule only buys time until the server is patched. A blocked request doesn't show that the server is patched, or that it wasn't compromised before the rule arrived.

## Reading the results

- **Only the site you name is tested.** If the site redirects to another host (anything but the same name with or without `www.`), wafmap sends no payloads, burst or test request there. It names the host, and you can run wafmap against that address if you are authorised to test it.
- **Blocked** means the WAF, or something in front of the site, refused the payload. It doesn't prove the application is safe: another payload, placement or encoding might get through.
- **Got through** means the payload reached the site without being refused. It doesn't prove the application is vulnerable, only that the perimeter didn't stop it.
- **Reached app** means the application answered with an error that matches the attack, so the payload got all the way to it. Look at these first.
- **A blocked client is not a blocked payload.** After many payloads some WAFs refuse the client outright. After ten confirmed blocks in a row, and after the last payload, wafmap sends its normal request again. If that is refused too, the blocks since the last good answer are reported as errors, left out of coverage, and the run stops and says that the site seems to block the whole client after attack payloads.
- **Dropped:** some WAFs block by closing the connection instead of answering. After each dropped connection wafmap sends the normal request again. If the site answers it as it did before, the payload counts as *possibly blocked*. If the site doesn't answer that either, it has gone down: the payload is reported as no answer, and after three in a row the run stops. If the site refuses that normal request too, it is refusing the client, and the payload is reported as no answer as well.
- **Confirmed blocked** means a block page or a blocking status the normal request didn't get. Possible blocks are counted as blocked but shown separately.
- **Coverage** (HIGH, MEDIUM or LOW) is the share of answered payloads that were confirmed blocked: 80% or more is HIGH, 50% or more is MEDIUM. Possible blocks count as answered but not as blocked. Payloads that errored or were rate-limited don't count either way.
- **JSON exports** start with `wafmap_version`. Each result row says why it counts as blocked (`block_page`, `status` or `dropped`) and which plugin, by ID and version, sent it. The summary's `blocked`, `blocked_pct` and `coverage` still count possible blocks, as in 1.0; `confirmed_blocked`, `confirmed_pct` and `confirmed_coverage` don't.
- **Possible** vendors are based on weaker signals. Treat them as leads to check, not findings.
- **Bot detections in the site's logs are expected.** wafmap is a script, not a browser, and doesn't pretend otherwise. Bot managers such as Akamai Bot Manager will typically flag its requests for things like a missing `Accept-Language` header, a TLS fingerprint that isn't a known browser's, or a User-Agent with no browser or device in it (the rate-limit test always names itself as wafmap). If those rules only score or log, the test runs normally. If they deny or challenge, the bot manager may block wafmap before the WAF or rate limit is reached, so the result describes the bot protection. Either way, the result applies to a non-browser client: traffic a site trusts as a real browser may be treated differently.
- **Every run names wafmap's TLS fingerprint.** For an `https://` site, the terminal, the web UI and the HTML and JSON reports show the JA4 of the TLS client hello wafmap sends ("TLS fingerprint", or `client_ja4` at the end of the JSON). `signatures` and `rate-limit` print it before they ask to continue, so it can be exempted first. Many WAFs and CDNs log a JA4 for each client: search the site's logs for it to find the run, or exempt it from bot rules for the length of a test, so the result describes the WAF. It is the same for every request of a run, and depends on the Python and OpenSSL wafmap runs on, so it can differ between machines. A proxy that opens its own TLS connection to the site shows the site its own fingerprint, not this one.

Results describe one site, from one place, at one time. Run the same test again after a change to compare.

The [methodology note](https://github.com/wafmap/wafmap/blob/main/docs/METHODOLOGY.md) explains every verdict in more detail, and which CVE test content wafmap publishes.

## Web interface

```bash
wafmap-gui
```

It opens in your browser at `http://127.0.0.1:8000` (or the next free port, up to 8050; pick one with `--port`) and runs the same three commands as three checks on one site: you enter the site once, and Discover runs first. The address it opens and prints ends in `?token=…`: that access token is the login, so other programs on your computer can't use the web interface. It changes each time wafmap-gui starts. If you open the page later, use the address printed in the terminal. `--no-token` turns the token off. Long runs show their progress and can be stopped, and every result can be saved as HTML or JSON. It only listens on your own machine. The terminal prints its address and any errors or warnings; add `-v` to log every request. Before a signature or rate-limit run it shows what will be sent and asks you to tick the authorisation box; start it with `wafmap-gui --yes` to have that box already ticked (the same as `-y` on the command line).

## Writing plugins

wafmap's knowledge lives in YAML files, so you can add a vendor or an attack category without touching Python. Every plugin lives in the [wafmap Hub](https://github.com/wafmap/wafmap-hub): the plugins bundled with each release are a copy of its official folder, and `wafmap plugins update` brings newer ones. Bundled plugins are licensed under Apache-2.0, like everything in the Hub.

If wafmap misses a vendor and you'd rather not write the plugin, [report it](https://github.com/wafmap/wafmap/issues/new?template=missing-vendor.yml). Include the output of `wafmap discover <site> -v -d` and a source for the signal that identifies the vendor.

| Plugin | Purpose |
|---|---|
| Detection | Recognise a CDN, WAF or bot-protection vendor |
| Attack | A category of payloads for `signatures` |
| Technique | A way to reshape blocked payloads for `signatures --evasion` |

### Detection plugin

One file per vendor. This example is illustrative, not a real vendor:

```yaml
name: "Example Edge"
type: "cdn"                       # cdn, waf, bot or other
patterns:                         # response headers
  - header: "x-example-edge"      # header is present
  - header: "server"
    contains: "ExampleEdge"       # header value contains this text
  - header: "x-cache"
    contains: "example"
    weight: weak                  # generic signal: not enough on its own
cookies:
  - "exedge_*"                    # Set-Cookie name; * matches a prefix
cname:
  - "example-edge.net"            # DNS CNAME ends with this
block_page:                       # how the vendor's block page looks
  status: [403]
  body:
    - "Request blocked by Example Edge"
  body_regex:                     # for IDs with a vendor-specific shape
    - "Incident #[0-9a-f]{8}-[0-9a-f]{4}"
ip_ranges:                        # optional (1.2.0+): the vendor's published edge networks
  - "<a network from the vendor's IP list, such as 104.16.0.0/13>"
```

- **Cite your sources.** Use signals from the vendor's documentation or well-known fingerprints, and note where each one comes from. Leave a signal out rather than guess.
- **Mark generic signals `weight: weak`.** A vendor is *confirmed* by one strong signal or two different weak ones.
- **Keep regular expressions simple.** They run against every site, so wafmap refuses a plugin whose `regex` or `body_regex` is over 200 characters, uses a backreference, repeats inside a repetition (such as `(a+)+`), or has optional parts, alternatives and counted repetitions that combine in too many ways (such as `(?:a?){32}`). A repetition must come after a character it can't match, and two repetitions need such a character between them (`-[a-z]+y[a-z]+` is refused, because `[a-z]` matches the `y`; `-[a-z]+-[a-z]+` is fine); a `regex` or `contains` must be text, not a number. `ip_ranges` must be public networks no broader than a /8 (IPv4) or /16 (IPv6), written without spaces, and may not overlap a private, reserved or documentation block. Names and other text may not hold control characters or text-direction marks. These limits apply to every plugin wafmap loads, whatever its source.
- **Pick the right `type`.** A CDN is never reported as a WAF unless its block page is seen. A cloud WAF that is also the site's edge network, proxying and caching every request (as Imperva and Sucuri do), keeps `type: "waf"` and adds `edge: true`, so it shows under both CDN and WAF.

### Attack plugin

One file per category. Each payload needs a unique `id`:

```yaml
name: Example_Category
description: What this category tests
cwe: "Example weakness (CWE-000)"
cve: CVE-0000-00000               # optional; a list if it covers several, or per payload
mitre_ttps:
  - "T1190: Exploit Public-Facing Application"
request:
  param: "q"                      # query parameter (default "q"),
                                  # or header: User-Agent, location: path, method: POST,
                                  # or method: POST with multipart: (fields, file) and cookies:
match_criteria:
  error_signatures:               # app error text: the payload reached the app
    - "<error message the app prints>"
payloads:
  - id: first_case
    payload: "<test string>"
    description: What this payload checks
```

Only add strings a WAF signature should block, not ordinary paths or requests. Use `wafmap.invalid` for any host name in a payload, so a vulnerable site never contacts a real server, and never send anything that changes or deletes data.

A payload can carry its own `request:` settings, which override the category's for that payload. For a multipart upload, `multipart:` takes `fields:` (name: value) and an optional `file:` (`field`, `filename`, `content`, `type`), with `{payload}` marking where the payload goes, plus `cookies:` (name: value) if needed.

A plugin can't set `Host`, `Content-Length`, `Transfer-Encoding` or other headers the HTTP client sets from the request itself: wafmap skips such a plugin or payload with a warning.

### Technique plugin

A technique plugin combines wafmap's built-in transforms; it never holds code or payloads of its own. It reshapes payloads that come from attack plugins:

```yaml
name: SQL_INLINE_COMMENTS
family: syntax                    # encoding, syntax or request
description: SQL comments in place of spaces
applies_to:                       # or "any"
  categories: [SQL_Injection]     # attack categories; sent_in: [query, form] limits placements
variants:
  - id: comments
    transforms:
      - replace: {" ": "/**/"}
```

Transforms: `case`, `replace` and `html_entities` change the text; then at most one of `percent_encode`, `double_percent_encode` or `percent_u` encodes it; `placement`, `duplicate_param`, `content_type` and `pad_body` (1 KB to 1 MB; a run sends at most 128 KB) change the request. Text changes come before the encoding. `wafmap plugins validate` reports a variant that breaks these rules. A `--plugins` folder may hold attack and technique plugins together.

### Plugin metadata

Any plugin can also say what it is, who wrote it and where its content comes from. All of it is optional:

```yaml
schema_version: "1"               # the plugin standard the file follows
id: example-category              # lowercase letters, digits, hyphens; defaults to the name
version: "1.0.0"                  # bump it whenever the content changes
author: your-github-handle
license: Apache-2.0               # an SPDX identifier
references:                       # https:// sources for the payloads or signals
  - "https://example.com/advisory"
min_wafmap_version: "1.1.0"       # the oldest wafmap the plugin works with
tags: [injection]
```

A plugin that needs a newer wafmap, or a newer `schema_version`, is skipped with a warning. Malformed metadata is ignored with a warning and the plugin still runs. Fields wafmap doesn't know are allowed. Results and JSON exports carry each plugin's `id` and `version`.

Community attack plugins are in the [wafmap Hub](https://hub.wafmap.com): download one and load its folder with `--plugins`. Plugins you don't want to share can stay in a folder of your own: load it with `--plugins DIR`. wafmap loads every `.yaml` file in it and its subfolders (not hidden ones). A file that isn't valid YAML, isn't a plugin, is larger than 256 KB or is too unusual to handle safely (nested more than 40 levels deep, or holding a number too long to use) is skipped with a warning, and the rest still load.

wafmap publishes a CVE test string only when it triggers the WAF rule without exploiting anything, and either a vendor published it as a test request or it was verified in a lab ([methodology](https://github.com/wafmap/wafmap/blob/main/docs/METHODOLOGY.md#which-cve-test-content-wafmap-publishes)). Recently disclosed CVEs that are still being exploited therefore wait: a string a WAF would block for them is often close to a working exploit. Such a CVE is added once a test request like that exists, or once it is old, patched and its test strings are widely published, as with Log4Shell. Until then, [check your WAF's own rules](#checking-coverage-for-recent-cves).

### Test your plugin

With a [development setup](#development):

```bash
wafmap plugins validate my-plugins/                    # checks every .yaml file in the folder
pytest -q                                              # checks every bundled plugin
wafmap discover <a site that uses the vendor> -v        # detection plugins
wafmap signatures <your test site> --only Example_Category   # attack plugins
```

`wafmap plugins validate` reports every problem with one message each, and exits with status 1 on any error: a plugin or payload wafmap would skip, a setting that would fail at run time, or malformed metadata. Warnings are likely mistakes in a plugin that still runs. Add `--strict` to also require `schema_version`, `id`, `version`, `author`, `license` and `references`.

Test attack plugins only against a site you are authorised to test, such as your own lab.

### Share it

Add it to the [wafmap Hub](https://hub.wafmap.com) with a pull request to [wafmap/wafmap-hub](https://github.com/wafmap/wafmap-hub) ([how to contribute](https://github.com/wafmap/wafmap-hub/blob/main/CONTRIBUTING.md)), whether it is an attack category, a vendor or a technique. Every plugin is checked and reviewed before it is added; anyone can then get it with `wafmap plugins update --community`, or load it with `--plugins`.

wafmap itself doesn't accept pull requests for now. If you'd rather not write the plugin, use the [missing vendor form](https://github.com/wafmap/wafmap/issues/new?template=missing-vendor.yml) for a vendor, or open an issue that names an attack category and links public sources for its payloads.

## Development

```bash
git clone https://github.com/wafmap/wafmap.git
cd wafmap
python3 -m venv .venv
source .venv/bin/activate
pip install -U pip  # editable installs need pip 21.3 or later
pip install -r requirements.txt  # wafmap in editable mode, plus pytest
pytest -q
```

To report a bug or suggest a change, open an issue first.

To report a security problem in wafmap itself, don't open a public issue: use [Report a vulnerability](https://github.com/wafmap/wafmap/security/advisories/new) on the Security tab, which only the maintainer can see.

## Troubleshooting

| Problem | Fix |
|---|---|
| `command not found: wafmap` | Activate the virtual environment you installed it into, or install it with `pipx`. |
| The first request is already blocked | The site may block non-browser clients: add `-u random`. |
| SSL or connection errors | Check the URL, your DNS and any proxy or firewall between you and the site. With `--proxy`, set `REQUESTS_CA_BUNDLE` to the proxy's CA certificate. |

## License

wafmap is licensed under the [Functional Source License, Version 1.1, ALv2 Future License](https://fsl.software/) (FSL-1.1-ALv2). See [LICENSE](LICENSE).

- **Free to use** for anything except a competing product: inside your company, for research and education, and in professional services for your clients, such as security assessments.
- **Not allowed:** offering wafmap, or something built from it, as a commercial product or service that does what wafmap does.
- **Becomes Apache-2.0:** each version can also be used under the Apache License 2.0 two years after its release.

Version 1.0.0rc1 was published under GNU GPL v3 and stays under that licence.

The plugins bundled with wafmap (`wafmap/plugins/attacks/` and `wafmap/plugins/detection/`) come from the [wafmap Hub](https://github.com/wafmap/wafmap-hub) and are licensed under the [Apache License 2.0](wafmap/plugins/LICENSE).
