# Changelog

## Unreleased

- New `when` key `form`: a regex on every submitted form field (urlencoded and multipart, lists and nested fields). Fields are matched as `name=value` in a light URL encoding, so patterns written for `query` work unchanged. The log detail names the field (`field=password`), never the value; a name that does not look like one is logged as `field=?`. The form is read on first use, after the ban check and the rules above, and capped at 8,000 characters per value and 64,000 per request. New `models/FormFields.cfc`.
- The `form` matcher reads JSON bodies as well, whatever their content type: frameworks such as ColdBox (`jsonPayloadToRC`) copy the keys of any JSON body into the same collection as form fields, so an injection only had to be sent as JSON to stay unseen. Nested keys are named with dots (`field=filter.name`), a list or plain value at the top level is `body`. Up to 1,000,000 characters are parsed; a body with a larger `Content-Length` is never copied. A form sent as `text/plain`, which Lucee parses like any other, is covered too. A snapshot built by hand may carry a raw `body`.
- Example config: new rule `exploit-probe-form` (shadow, `strike: false`), the SQL patterns of `exploit-probe` for form fields, plus statements appended after a semicolon. README section "Injection through forms".
- Example config: the SQL patterns recognise disguised separators and quotes: URL-encoded comments (`%2F**%2F`), MySQL version comments (`/*!50000AND*/`), `%0b %0c %0d %a0`, and quotes encoded up to four times. Before, `id=1%2F**%2FUNION%2F**%2FSELECT%2F**%2F1` passed.
- Specs: 18 in the new `FormSpec`, including real posts through the engine's form parser and hostile JSON (deep nesting, hundreds of thousands of empty lists); one more in `ExploitProbeSpec`.

## 0.3.0 (2026-12-25)

- Challenge page: `challenge.botd: "report"` inlines [BotD](https://github.com/fingerprintjs/BotD) 2.0.0 (MIT, vendored under `vendor/botd`, built with its usage ping disabled) and posts the verdict to `challenge.botdPath` (`/__requestguard/botd`) before the cookie flow runs. The guard answers 204 ahead of any routing and hands the sinks a `BOTD-<kind>` decision (clean, headless_chrome, selenium, ..., timeout/error/nolib) with the issuing rule and the challenged page; no strike, nothing blocked. The post is bound by a nonce (HMAC over day, client IP, rule, page, today or yesterday); anything else is `BOTD-invalid`. Measurement only: a JS challenge is passed by any headless browser, this shows which share of the passes a client-side detector would have caught. Default `off`.
- `snapshot()` reads the request body only for that report request (capped at 4 kB).
- The verdict carries the vendored BotD version (`botd=2.0.0` in the log line), read from `vendor/botd/VERSION`.
- Vendoring made reproducible: `package.json` pins `@fingerprintjs/botd` and esbuild, `scripts/update-botd.sh` rebuilds `vendor/botd` from the pin (or bumps it), Dependabot watches the pin, and a GitHub Actions workflow fails when the vendored build differs from a fresh build. The same workflow runs the specs on Lucee 6.2.7 and BoxLang 1.18 for every push and pull request.
- Example config: new rule `exploit-probe` (shadow, `strike: 10`) for vulnerability scans: probe paths, SQL injection and other payloads in the query string, attack tools by user agent. README section "Exploit probes" says what to check before enforcing it.
- Specs: 5 for the report mode in `ChallengeSpec`, 7 in the new `ExploitProbeSpec`, including long repetitive input. The seed-file spec no longer depends on the age of the checkout.
- `ModuleConfig.cfc` reports the package version again (it had stayed at 0.1.0).

## 0.2.3 (2026-10-29)

- Sinks that leave the JVM (`haproxy`, `crowdsec`) are delivered off the request thread. Until now every sink ran synchronously inside `emit()`, so a slow HAProxy stats socket or CrowdSec Local API (up to four HTTP calls of `timeoutSeconds` each on a cold token) was paid by the blocked request. New `models/sinks/AsyncSink.cfc` decorator: one short-lived thread per decision, at most `asyncMaxInFlight` (8) in flight per sink, decisions beyond that dropped and logged once a minute rather than queued or delivered inline; a throwing inner sink is counted and logged, never thrown. `"async": false` per sink entry opts out, `"async": true` moves a `log` sink off the thread too; `otel` is never wrapped. The sink list logged at load reads `HAProxySink (async)`.
- CrowdSec LAPI sink on BoxLang: a refused connection comes back as a synthetic 502 with body "Connection Failure", not status 0, so it was reported as a login failure (`CrowdSecLogin`, "login answered 502") instead of a connection failure; both shapes are now `CrowdSecHttp`.
- Specs: `AsyncSinkSpec` (4) with a `SlowSink` double. Kept out of `SinksSpec.cfc`: at that size Lucee 6.2.7 split the compiled class and the specs started calling the wrong closure.

## 0.2.2 (2026-10-28)

- CrowdSec LAPI sink: the login function was named `token()`, which Lucee resolves to the cached `variables.token` string inside the component, so every push failed with "No matching function [TOKEN]"; renamed, and a spec now drives the login path. Sink exceptions are logged once per sink and minute instead of being swallowed; the guard logs its sink list and the CrowdSec sink its LAPI target at load.

## 0.2.1 (2026-10-28)

- CrowdSec LAPI sink, from the first real deployment: one push per address and `repushSeconds` (default 600) instead of one per request of a banned client; `origin` configurable (`cscli` for bouncers that only act on known origins); `machineId` accepts `env:NAME` like the password, so one config serves several nodes; `User-Agent: cfRequestGuard/<version>`, which the LAPI's login parser requires; an information line per successful push.

## 0.2.0 (2026-10-28)

- Verifier: a crawler allow-list whose generation stamp is older than `maxAgeDays` is still used for verification. Before, a stale list made the bot "unusable" and every client wearing its UA was trusted unverified, skipping the strike ban and every `unless: trustedBot` rule; Bing's bingbot.json has carried `creationTime` 2024-01-03 for years, so a spoofed bingbot UA bypassed everything. Only a list with no data at all still disarms. The reason string carries "(list stale)". New `Lists.hasData()`.
- Strike weight: a deny rule's `strike` takes a number besides true/false, so one hit can count for several strikes (`strike: 10` bans on the first hit with the default threshold of 10). Meant for honeypot paths no browser and no well-behaved crawler ever requests.
- CrowdSec sink: besides the local JSON log for acquisition it can now push selected decisions (default: strike bans) as alerts with a ready decision to a CrowdSec Local API, local or remote (`lapi` block: url, machineId, password with `env:` support, labels, scenario, type, duration, timeout). Machine login with a cached token, one retry on 401, failures logged and never thrown into the request.
- docs/crowdsec.md: step-by-step for both paths (acquisition, parser, scenario, machine registration, verification); README "Edge feedback" section.

## 0.1.0 (2026-10-15), first public release

Squashed from the private development history (2026-10-09 to 2026-10-15):

- Core: `inspect( snapshot ) -> decision` and `enforce( decision )`, ordered JSON rules with `when` / `unless`, actions allow, deny, ignore, challenge, ratelimit, tarpit, log; per-rule and global shadow mode.
- Trusted-proxy aware client IP resolution; verified crawlers by published IP lists (Google, Bing, Apple, OpenAI) or forward-confirmed rDNS.
- HMAC day-keyed challenge cookie bound to the client IP; the page reloads once per tab and then waits for a click, so a rejected cookie never loops. Challenge rules stay in shadow until a secret is configured.
- Progressive rate limiter and strike ladder on a pluggable store: memory, or a CacheBox region with memory fallback. Trusted bots are never struck or banned.
- IP lists with seed file, background refresh, minimum-size floor and store persistence.
- Sinks: log, OpenTelemetry (FusionReactor marking opt-in), HAProxy and CrowdSec stubs. Optional ColdBox module adapter.
- rDNS lookups fenced by per-bot ranges, an in-flight budget and a timeout; verdicts cached per IP.
- Config as `.json.cfm` (JSON wrapped in `<cfabort>` and a comment) so it cannot be fetched over HTTP; hot reload on file change is the host application's job (see README).
- Verified on Lucee 6.2.7 and BoxLang 1.18 with `bx-compat-cfml`.
