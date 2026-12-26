# Public quantum-readiness grade

One letter, A to F, for a public HTTPS endpoint, answering a single question: **is traffic to this
site protected against "harvest now, decrypt later"?** That means recording encrypted traffic today
and decrypting it once a cryptographically relevant quantum computer (CRQC) exists.

- Code: `backend/services/public_grade.py` (probe, rubric, storage, CLI) and
  `backend/routers/public_grade.py` (HTTP surface and CORS).
- Tests: `backend/test_public_grade.py` and `backend/test_public_instrument.py`. None of them use
  the network.
- Rubric version: `2026-11.1`. The JSON field `rubric_version` carries it, and a cached result from
  an older rubric is never served as current.

It is separate from the organisation scanner. It runs no org scan, reads and writes no
organisation's data, and leaves `MORROW_SCAN_REQUIRE_VERIFIED_DOMAINS` alone: that setting governs
the real scanner. It stores results in its own table (`public_grade_checks`) and appends to the
shared abuse log (`public_check_log`, outcomes prefixed `grade_`).

## API

Base URL: `https://morrow.soqlab.com/api/public`. No authentication. GET only.

| Route | What it returns |
|---|---|
| `GET /grade/{domain}` | The graded result as JSON. `?fresh=1` forces a re-check and has a stricter limit. |
| `GET /grade/{domain}.txt` | The same result as about 15 plain lines, for `curl`. No ANSI codes. |
| `GET /badge/{domain}.svg` | A shields-style badge reading "quantum-ready \| A". The grade appears as text, so the badge does not rely on colour alone. Cached for 3 h. A grey "?" badge is cached for 5 min. |
| `GET /stats` | Aggregate counts only: `public_checks_total`, `public_checks_7d`, `domains_checked`, `pq_share_7d`, `grades_7d`, `generated_at`. |
| `GET /history/{domain}` | Up to 30 stored checks, newest first: `[{scanned_at, grade, group, post_quantum}]`. |

Errors use the body `{"error": str, "detail": str}`:

| Status | When |
|---|---|
| 400 `invalid_domain` | The input is not a bare public hostname. |
| 403 `refused_target` / `refused_optout` | A non-public address, this server's own address, or an opted-out domain. |
| 429 `rate_limited` / `busy` | A rate limit or the concurrency cap. The response carries `Retry-After`. |
| 503 `disabled` | The feature is switched off. |
| 504 `unresolvable` / `unreachable` | No DNS answer, or nothing accepted a connection on 443 in time. |

Besides the fields in the contract, a result also carries `tls.untested`, `key_exchange.observed`,
`certificate.verified`, `platform`, `reasons`, `connections` and `notes`.

CORS: only the origins in `MORROW_PUBLIC_API_CORS_ORIGINS` (default `https://soqlab.com`,
`https://www.soqlab.com`, `http://localhost:3100`) are allowed, for GET and HEAD, never with
credentials. This is handled by `PublicApiCorsMiddleware` on `/api/public` only, outside the
application-wide CORS middleware, which allows credentials for the console's own origins.

## Rubric (2026-11.1)

The checks run in this order, and the first one that matches decides the grade:

| Grade | Condition |
|---|---|
| **F** | No TLS on 443. Or the certificate does not verify against the public web PKI (Mozilla roots via certifi) or has expired. Or a modern client is given a key exchange without forward secrecy (static RSA key transport chosen for a default client). |
| **A** | Post-quantum key exchange (for example X25519MLKEM768) is chosen when the server is offered post-quantum and classical groups together, TLS 1.3 is used, TLS 1.0 and 1.1 are disabled, and none of the B weaknesses apply. |
| **B** | Post-quantum key exchange, but a weakness remains. The weakness is one of: TLS 1.0/1.1 enabled; weak suites accepted; RSA key transport accepted as a fallback; a certificate that expires in under 14 days; or pure ML-KEM with no classical half (see refinement 4). |
| **E** | No post-quantum key exchange, plus legacy settings: TLS 1.0/1.1 enabled without TLS 1.3, or weak suites accepted. |
| **C** | TLS 1.3 with forward-secret classical key exchange only. Traffic recorded today is at risk. |
| **D** | TLS 1.2 at most, with forward-secret (EC)DHE. |

"Weak suites" means 3DES, RC4, DES, NULL, EXPORT, MD5 and anonymous suites. ECDHE suites in CBC
mode with SHA-1 do not count as weak here: they are dated but not broken, and nearly every large
site still offers them to old clients.

### Refinements to the brief, and why

1. **Accepting RSA key transport is not an automatic F.** The brief listed "RSA key transport
   accepted" under F. The first live run showed that google.com, cloudflare.com and example.com all
   still accept `AES128-GCM-SHA256` (static RSA) as a fallback for old clients, while every modern
   client gets X25519MLKEM768. Grading them F would say their traffic has no forward secrecy, and
   that is false for every browser in use. The rule now has two parts:
   - F applies when the server gives a **default modern client** a key exchange without forward
     secrecy.
   - Accepting static RSA only as a fallback is a weakness. It is listed in `reasons`. Under
     post-quantum key exchange it caps the grade at B. Under classical key exchange it stays a C or
     D with the weakness stated.

   SSL Labs makes the same distinction.
2. **Under post-quantum key exchange, weak suites cap the grade at B, not E.** The brief listed
   "weak TLS 1.2 ciphers" under both B and E. The rubric resolves this as written for B. E is
   therefore the legacy grade for sites without post-quantum key exchange.
3. **A classical TLS 1.3 site with TLS 1.0/1.1 still enabled is a C, not an E.** This follows the
   brief: E is "TLS 1.0/1.1 with no TLS 1.3". The legacy versions are listed in `reasons` and the
   fixes.
4. **Pure ML-KEM (no classical half) counts as post-quantum but is capped at B** (since 2026-12),
   with `hybrid: false`. For the general internet a hybrid such as X25519MLKEM768 is graded above
   pure post-quantum such as MLKEM1024: the hybrid keeps the session key secure while either half
   holds, so a future flaw in ML-KEM (structured lattices are young; see the November 2026 lattice
   results and NSA's December 2026 advice to prefer hybrids and keep cryptography replaceable)
   leaves the classical half standing. CNSA 2.0 lets US national security systems run pure
   ML-KEM-1024; this grade is about public sites, and the cryptographer summary says so. The probe
   offers only hybrids alongside classical groups, so no stored grade changed and the rubric
   version was not bumped (a bump would empty the league until every domain is re-graded).
4a. **The ML-KEM level is shown, never penalised.** `key_exchange.security_level` gives the ML-KEM
   parameter set inside the group, its NIST security category (ML-KEM-512: 1, ML-KEM-768: 3,
   ML-KEM-1024: 5; FIPS 203), whether it is the CNSA 2.0 set (ML-KEM-1024 only), and one plain
   sentence that also appears in `reasons`. ML-KEM-768 is what browsers and CDNs use and is the right
   level for the general internet; it does not lower a grade.
5. **If the key-exchange group cannot be read** (the probe failed), the site is graded as
   classical, and `key_exchange.observed: false` says so. The checker never assumes post-quantum
   key exchange.

The certificate's signature algorithm is **never penalised**. Browsers cannot use ML-DSA
certificates yet. A signature also only has to resist forgery while the connection is live, so a
recorded session is not exposed through it. The cryptographer summary says this explicitly.

### "Expiry date for secrets": the decrypt-year range

When key exchange is not post-quantum, `exposure` gives `decrypt_year_low: 2035` and
`decrypt_year_high: 2040`.

The source is the **Global Risk Institute, *Quantum Threat Timeline Report 2025***, by Michele
Mosca and Marco Piani (evolutionQ), published 9 March 2026. It surveyed 26 experts in 2025:
<https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/>.

- The experts put the chance of a CRQC, meaning a quantum computer that can break RSA-2048 within
  24 hours, at **28-49% within 10 years** ("quite possible").
- They put it at **51-70% within 15 years** ("likely").

Counted from the 2025 survey, that is 2035 to 2040. These are expert-survey probabilities, not a
prediction, and the `basis` string says so. When a new edition is published, update
`DECRYPT_YEAR_LOW/HIGH`, `EXPOSURE_BASIS` and `RUBRIC_VERSION` together.

When key exchange is post-quantum, `recorded_traffic_at_risk` is false, both years are null, and
the source is NIST FIPS 203.

### How long the data must stay private: Shelf-Life

The harvest clock on `/<domain>` also needs the other side of Mosca's inequality: how long the
data sent today has to stay secret. That comes from **Shelf-Life v0.2**
(<https://github.com/soqlab/shelf-life>, *Shelf-Life: confidentiality lifetimes of data
categories*, SOQLAB and contributors, CC BY 4.0): 51 entries, 13 data categories, the EU, UK, US,
Germany, Canada, Australia and one jurisdiction-neutral entry, each with a range, its basis
(`legal_minimum`, `legal_retention`, `sector_guidance` or `reasoned_estimate`), a confidence and
legal citations. It is not legal advice.

- The file is vendored unchanged in `backend/data/shelf-life/` (with its `.sha256` and a `NOTICE`),
  so it works offline. `.gitattributes` keeps its bytes exact. `services/shelf_life.py` checks the
  SHA-256 against both the published `.sha256` file and a value pinned in code before using it; a
  file that does not match is logged and not used, and the clock falls back to its example buttons.
- `GET /api/public/shelf-life` serves it trimmed for the page (categories, jurisdictions, entries
  with `min`, `max`, `years`, `basis`, `confidence` and verified citation links, the TLD table,
  attribution), `Cache-Control: public, max-age=3600` (300 when the file was refused, with
  `available: false` and the reason).
- The clock's picker sets the dial to an entry's `max` (the conservative end; `value` if an entry
  has one) and shows the range. The jurisdiction defaults from an obvious country-code TLD (`.uk`
  UK, `.de` Germany, EU member TLDs and `.eu` EU, `.ca`, `.au`, `.us`/`.gov`/`.mil`), otherwise the
  person's last choice on this device. A category with no entry for that jurisdiction uses the
  jurisdiction-neutral entry, then the law containing it (Germany to EU), then the first of EU, US,
  UK, Germany, Canada, Australia, and says so. Links: `?data=health&jur=GB` (`data` is a category id
  or its first word), together with `?keep=`, `?qday=` and `?switch=`. The dial goes to 130 years,
  every year to 40, every two to 80, every five after, plus every catalogue value.

### Your quantum risk in one sentence

Every report starts with one sentence (services/risk_sentence.py): the public check at `/<domain>`,
the instrument's `/scan/<id>` and `/estate/asset/<key>`, and the console's scan results. For example:
"Your personal data sent to api.example.com today could be read from about 2035 (expert estimates:
2035 to 2040), but it needs to stay private until 2096. Fix 2 settings and traffic from then on can't
be read with a quantum computer." It joins numbers Morrow already has: the year from the harvest
clock's estimate (always "about", with the survey's range), how long the data must stay private from
Shelf-Life (`max` of the entry, as on the dial), and how many settings fix it (`settings_to_fix` on
the public grade: `pq`, `protocols`, `ciphers`, `certificate`; on a console scan, the findings with
a remediation). Until the person picks a kind of data it assumes personal data under the law the
TLD suggests (else EU) and says so under the sentence, with a picker that changes it in place and
keeps it in `?data=&jur=` (the harvest clock follows). A host that is already safe, not encrypted,
or not reached gets that answer instead. `GET /api/public/risk-sentence?host=&state=&fixable=&data=&jur=&observed=&others=`
(`state`: `safe`, `at_risk`, `no_tls`, `unknown`) returns the sentence and what it was built from;
`GET /api/public/grade/<domain>` carries it as `risk` for the default kind of data.

## Web, mail and DNS: the whole domain

`GET /api/public/domain/{domain}` (services/domain_check.py; `?fresh=1` re-checks, `?stored=1` only reads) answers in three rows, `rows.web`, `rows.mail` and `rows.dns`, each with `tone` (good, warn, bad, unknown, none), `label`, `headline`, `todo` and `facts`, plus the raw parts. The panel shows on /<domain>, on /r/<domain> and on the proof page.

* **Web** is this grade, from the store when it is under an hour old, else one check (charged once).
* **Mail**: the MX records (RFC 7505 null MX means no mail; a subdomain without MX uses its zone), who runs the mail (from the MX names; a label only), MTA-STS (`_mta-sts` TXT and, when present, the policy's mode from `https://mta-sts.<domain>/.well-known/mta-sts.txt`, at most 64 KB), TLS-RPT (`_smtp._tls` TXT) and DANE (`_25._tcp.<mx>` TLSA). With `MORROW_PUBLIC_MAIL_CHECK=1` and outbound port 25 open, or through a mail probe relay where it is not (below), each of the first `MORROW_PUBLIC_MAIL_MAX_MX` (2) MX hosts gets two connections: banner, EHLO, STARTTLS, then this grade's own ClientHello (post-quantum groups first) to read the group chosen; and banner, EHLO, STARTTLS, a full handshake (pyOpenSSL, to read the served chain on Python 3.11), QUIT. Never MAIL FROM or RCPT. SMTP replies are parsed strictly (one code per reply, at most 2 KB a line, 64 lines, 16 KB a connection); bytes after the STARTTLS go-ahead are refused. MX hosts that resolve to non-public addresses are refused by the same guard as the grade; opted-out mail hosts are skipped.
* **DNS**: DS at the parent and DNSKEY in the zone give signed, unsigned or "keys but no DS"; each algorithm is named. Every DNSSEC algorithm in use (RSA, ECDSA, EdDSA, DSA, GOST) is breakable by a large quantum computer and no post-quantum DNSSEC algorithm is standardised (IETF Internet-Drafts only: draft-westerbaan-dnssec-mldsa, draft-kaizer-dnsop-ml-dsa-mtl-dnssec; checked 2026-12-18). A signature only has to resist forgery while it is relied on, so this is not a harvest-now-decrypt-later exposure. CAA is read from the name up to its zone (RFC 8659).

Port 25: Render blocks outbound port 25 on every service (https://render.com/docs/outbound-connections), so morrow.soqlab.com runs with the mail-server check off and the mail row says the mail servers' encryption was not measured from this server, and why. `GET /api/public/domain-health` reports the flag and a cached port-25 egress test (one TCP connection to `MORROW_PUBLIC_MAIL_EGRESS_TARGET`, banner, QUIT). A self-hosted copy on a network that allows port 25 can turn the check on. A copy on a network that blocks it can hand the two SMTP connections to a mail probe relay:

### Running the mail probe relay

The relay (backend/mail_relay_server.py) is a second, small server on a network where outbound port 25 is open. The main service still does everything else: the MX lookup, the opt-out list, the address guard, the budgets, the cache and the verdict. For each MX host it sends the relay the host name and the one address it resolved and vetted; the relay vets that address again, makes the same two connections with the same code (`domain_check.measure_mx`) and returns the same answer, which the main service marks `"via": "relay"` (`mail.smtp.via`, and "Measured from" in the row's facts). Nothing is deployed until you do these three things.

**1. Pick a host.** It needs:

* outbound TCP port 25 open. Many cloud and home networks block it, so ask before you rent. The relay tests this once at start (one connection to `MORROW_PUBLIC_MAIL_EGRESS_TARGET`, banner, QUIT) and its first log lines say "outbound port 25 is open" or that it is not;
* a public HTTPS name whose certificate the main service can verify (the main service refuses `http://`, except for localhost);
* Python 3.11 or later, or Docker. No database and no Redis;
* a clock within 60 seconds of the main service's (NTP);
* ideally reverse DNS for its address under your own domain: mail operators see the relay's address in their logs, not the main service's.

**2. Start it.** Make one secret, 32 characters or more, and keep it somewhere safe; both sides get the same value:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

From a checkout:

```bash
cd backend && pip install -r requirements.txt
MORROW_PUBLIC_MAIL_RELAY_SECRET=<the secret> python mail_relay_server.py
```

or from the API image of a release that contains the file (it is checked by scripts/test-production-image.py):

```bash
docker run -d --restart unless-stopped -p 127.0.0.1:8025:8025 \
  --env-file /etc/morrow-mail-relay.env -e MORROW_PUBLIC_MAIL_RELAY_HOST=0.0.0.0 \
  ghcr.io/soqlab/morrow:<version>-api python mail_relay_server.py
```

where `/etc/morrow-mail-relay.env`, readable by root only, holds the line `MORROW_PUBLIC_MAIL_RELAY_SECRET=<the secret>`.

It listens on 127.0.0.1:8025 in plain HTTP, so put HTTPS in front of it: any reverse proxy that holds a certificate for the name (for example `caddy reverse-proxy --from relay.example.org --to 127.0.0.1:8025`), or give the relay a certificate itself with `MORROW_PUBLIC_MAIL_RELAY_TLS_CERT` and `MORROW_PUBLIC_MAIL_RELAY_TLS_KEY`. It does not start without the secret (`python mail_relay_server.py --check-config` checks the settings and exits). `GET /healthz` answers `ok`. As a systemd service:

```ini
[Service]
WorkingDirectory=/opt/morrow/backend
EnvironmentFile=/etc/morrow-mail-relay.env
ExecStart=/opt/morrow/venv/bin/python mail_relay_server.py
Restart=on-failure
DynamicUser=yes
NoNewPrivileges=yes
[Install]
WantedBy=multi-user.target
```

with the same `/etc/morrow-mail-relay.env`.

**3. Tell the main service.** Set two variables there (render.yaml lists both with `sync: false`, so on Render they are typed into the dashboard) and restart it:

| Variable | Value |
|---|---|
| `MORROW_PUBLIC_MAIL_RELAY_URL` | the relay's address, for example `https://relay.example.org` |
| `MORROW_PUBLIC_MAIL_RELAY_SECRET` | the same secret |

`MORROW_PUBLIC_MAIL_CHECK` can stay 0: it is about connections from the main server itself. `GET /api/public/domain-health` then carries `mail_relay` (`usable`, `problem`, the relay's host name and how the last call went; never the secret), and `GET /api/public/domain/<domain>?fresh=1` shows a measured mail row. With neither variable set, or with one missing, a secret under 32 characters or an `http://` address, the relay is not used and the mail row is what it was before; `problem` says which. /about-scanner and the acceptable-use statement say that the connections come from a separate server while a relay is in use.

**What the relay will and will not do.** It is a server that opens connections when asked, so it is held shut:

* Every request carries `X-Morrow-Relay-Timestamp` and `X-Morrow-Relay-Signature: v1=<HMAC-SHA256>` over the time and the whole body under the shared secret, compared in constant time. A request more than 60 seconds from the relay's clock is refused, and so is a second copy of one already acted on. The answer is signed too, over the request's signature and its own body, so an answer cannot be made up or replayed for another question. The secret is never in a URL, a log line or an answer.
* A request names a host, an address and the EHLO name, and nothing else: there is no port field, and an unknown field is refused. The connection goes to port 25.
* The address is checked again at the relay by the grade's own guard (`public_grade.refusal_reason`): private, loopback, link-local, carrier-grade NAT, reserved, wrapped and the relay's own addresses are refused, whatever the caller checked. Hosts in the relay's own `MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS` are never contacted.
* At most `MORROW_PUBLIC_MAIL_RELAY_PER_MINUTE` (60) measurements a minute and `MORROW_PUBLIC_MAIL_RELAY_CONCURRENCY` (8) at once; more get 429. Request bodies are at most 2 KB, answers at most 64 KB and rebuilt field by field, and each SMTP connection keeps the limits above (`MORROW_PUBLIC_MAIL_TIMEOUT`, 2 KB a line, 16 KB a connection).
* It says the EHLO name the main service publishes on /about-scanner (`MORROW_PUBLIC_MAIL_EHLO_NAME` on the relay pins it), reads the greeting, says EHLO, STARTTLS, makes the TLS handshake and says QUIT. Never MAIL FROM, RCPT or a message.
* It logs one line per request: the MX host and the outcome.

**When the relay fails.** A relay that is down, slow (`MORROW_PUBLIC_MAIL_RELAY_TIMEOUT`, 26 s), rate limited, or that answers with anything unsigned, oversized, about another host or of the wrong shape counts as no measurement: the host's status is `relay_failed` and the mail row says "Not measured" and why. It never guesses and never presents an earlier answer as this one. The main service follows no redirects and uses no proxy to reach it. To change the secret, set the new value on both sides; until both have it, the mail row says "Not measured".

Budgets: per client IP 10 a minute (`MORROW_PUBLIC_DOMAIN_IP_PER_MINUTE`) and 60 new checks an hour (`MORROW_PUBLIC_DOMAIN_IP_PER_HOUR`), fresh re-checks as the grade's, 12 checks of one domain an hour, 600 an hour in all; answers are stored in `public_domain_checks` and reused for the grade's cache period.

## Fixes

Each fix has the fields `{id, title, applies_to, snippet, notes, requires}`.

The platform is identified from the `Server` header plus CDN headers such as `cf-ray` and
`x-amz-cf-id`. The response's `server_software` field is the raw `Server` header, or null when the
site sends none. When the platform is unknown, the fixes for every server are returned.

| Platform | Change | Requires |
|---|---|---|
| nginx | `ssl_protocols TLSv1.2 TLSv1.3;` and `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;` | nginx built against OpenSSL 3.5+. On 3.5, the default `auto` already includes X25519MLKEM768. |
| Apache httpd | `SSLProtocol -all +TLSv1.2 +TLSv1.3` and `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1` | mod_ssl 2.4.8+ on OpenSSL 3.5+ |
| Caddy | The defaults already include it. The explicit form is `tls { protocols tls1.2 tls1.3; curves x25519mlkem768 x25519 secp256r1 }` | Caddy 2.10+ (Go 1.24) |
| HAProxy | `ssl-default-bind-options ssl-min-ver TLSv1.2` and `ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384` | Linked against OpenSSL 3.5+ or AWS-LC (check `haproxy -vv`) |
| IIS (Schannel) | `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0`, plus the Schannel registry keys that disable TLS 1.0/1.1 | Windows Server 2025 with KB5099536 (July 2026). Not possible on 2022 or earlier, which is stated honestly; the only route there is a proxy or CDN. |
| Cloudflare | Set Minimum TLS Version to 1.2 (dashboard or the `min_tls_version` API). The edge already negotiates X25519MLKEM768. | The proxy (orange cloud) enabled for the hostname |
| Other CDN | A provider setting, not an origin change. Check the provider's TLS docs. | — |

These were checked against:

- nginx `ngx_http_ssl_module` documentation
- Caddy `tls` directive documentation
- Microsoft's "Windows TLS 1.3 and Post Quantum Crypto FAQ"
- Apache mod_ssl `SSLOpenSSLConfCmd`
- the HAProxy configuration manual and HAProxy's post-quantum blog post

HAProxy notes that stock builds may lack the hybrid groups, which is why `requires` points at
`haproxy -vv`.

## What one check contacts

All traffic goes to one hostname, on one address resolved once and pinned, on port 443. A check
makes about 12 short connections, at most 6 in parallel:

1. A verified handshake. If it fails, a verified legacy handshake, or an unverified one to read the
   certificate.
2. One handshake each pinned to TLS 1.2, 1.1 and 1.0.
3. The existing ClientHello probe, offering the hybrid groups first, followed by one probe per
   standardised hybrid group.
4. One TLS ≤1.2 handshake offering only RSA key transport.
5. One offering only weak suites.
6. One `HEAD /` that reads at most 8 KB of headers and follows nothing. It sends
   `User-Agent: MorrowPQCheck/1.0 (+https://morrow.soqlab.com/about-scanner)` and an `X-Morrow-Check`
   header naming the host's own result page (see "The scanner says who it is" below).
7. One handshake that reads the certificate chain the server sends (at most 10 certificates; no
   AIA fetch). The chain is judged against the March 2027 P-256 CA deadline (services/ca_p256.py):
   Chrome 164+, Edge and Apple block a chain with any ECDSA P-256 CA from 15 March 2027, and
   Windows drops P-256 roots on 23 February 2027. The result's `ca_p256` block carries the
   headline, the dates, the fix, the chain read and the primary sources; it never changes the grade.

A typical check takes 3-4 seconds. The connection timeout defaults to 5 s, and the whole check is
cut off after 25 s.

## Safety

- **Input.** A bare hostname only: no scheme, port, path, query or userinfo. Names are
  IDNA-normalised, lowercased, have any trailing dot stripped, and may be at most 253 characters.
  IP literals are refused.
- **SSRF.** The name is resolved once. It is refused if *any* answer is private, loopback,
  link-local, CGNAT (100.64/10), multicast, reserved or unspecified. IPv4-mapped, 6to4 and NAT64
  addresses are unwrapped before the check, and this server's own addresses are refused too. That
  last list is the hostname's addresses plus `MORROW_PUBLIC_GRADE_SELF_ADDRESSES`.
  - The check is `alert_routing.ip_is_public` plus `public_grade.refusal_reason`.
  - Every connection then goes to that one IP, with SNI set to the hostname, so DNS rebinding has
    no second lookup to exploit.
  - The public-check opt-out list (table plus `MORROW_PUBLIC_CHECK_OPTOUT_DOMAINS`) is honoured
    before resolution.
- **Budgets.** These run through `services/org_rate_limits.py`, which is backed by Redis when
  configured, so all replicas share them:

  | Budget | Limit |
  |---|---|
  | Per client IP | 10/min |
  | `fresh=1` per IP | 3/min |
  | Per domain | 12 checks/h, half that for fresh |
  | Global | 600 checks/h |

  There is also a per-process concurrency cap of 4. When it is full, the API answers 429 after
  waiting 3 s. A per-domain lock stops two simultaneous cache misses from probing twice, and the
  per-domain cache lasts 1 h.

## Storage

The table is `public_grade_checks`:

| Column | Notes |
|---|---|
| `id` | |
| `domain` | |
| `scanned_at` | |
| `grade` | |
| `key_exchange_group` | Named this way, not `group`, which is an SQL reserved word. |
| `post_quantum` | |
| `rubric_version` | |
| `result_json` | |

The stored checks have a size ceiling, `MORROW_PUBLIC_GRADE_MAX_MB` (256). The server looks every
ten minutes (`public_grade.prune`, with the security journal's retention) and does nothing while the
table is under it. Over it, in this order and only as far as needed:

1. a check that a newer check of the same domain has replaced keeps its date, grade, key exchange,
   TLS versions, certificate facts and certificate-chain result, and loses the generated text (the
   explanations and fix instructions), oldest first. `/history/{domain}?detail=1` marks such an entry
   `"detail": "reduced"`;
2. a domain on no list (the Tranco names, the sector lists, the post-quantum ready list) is removed
   whole, the one checked longest ago first. Asking for it again measures it again;
3. replaced checks are removed, oldest first.

The newest check of a listed domain is never removed or reduced. If those alone take more than the
ceiling the server logs that the ceiling is too low and removes nothing more. On SQLite the file does
not shrink when rows go; the space is reused.

There is no organisation column. The table lives in the feature store and is created by
`public_grade.init_tables()`, registered as the deferred schema `public_grade` next to
`public_check`. That is the same mechanism as the `public_check_*` tables, so it works on SQLite and
on Postgres. It is not an Alembic revision: the Alembic chain covers the product database, not the
feature store.

## Command line (league tables, CI)

Run from `backend/`. It needs no database:

```
python -m services.public_grade --batch domains.txt --out results.jsonl --concurrency 32 --timeout 8
python -m services.public_grade example.com          # one domain, text form
python -m services.public_grade example.com --json   # one domain, JSON
```

- **Input** (`domains.txt`): one domain per line. `#` comments and blank lines are ignored, and in
  `rank,domain` lines (the Tranco format) the last field is used.
- **Output**: one contract object per line. A failure is written as
  `{"domain", "scanned_at", "error", "detail"}`.
- **Resuming**: domains already present in `--out` are skipped, and each result is appended and
  flushed as it finishes. The same SSRF guard applies, and opt-outs are read from the environment
  only.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `MORROW_PUBLIC_GRADE_ENABLED` | 1 | Master switch for the API |
| `MORROW_PUBLIC_GRADE_CACHE_SECONDS` | 3600 | Per-domain cache |
| `MORROW_PUBLIC_GRADE_IP_PER_MINUTE` | 10 | Requests per IP per minute |
| `MORROW_PUBLIC_GRADE_IP_PER_HOUR` | 60 | New checks (not cached answers) one IP can start in an hour; never more than half of `MORROW_PUBLIC_GRADE_GLOBAL_PER_HOUR` |
| `MORROW_PUBLIC_GRADE_FRESH_PER_MINUTE` | 3 | `fresh=1` requests per IP per minute |
| `MORROW_PUBLIC_GRADE_DOMAIN_PER_HOUR` | 12 | Checks of one domain per hour |
| `MORROW_PUBLIC_GRADE_GLOBAL_PER_HOUR` | 600 | Checks per hour, whole service. Spent last: a refused name, a cached answer and a client over its own limits never use it |
| `MORROW_PUBLIC_GRADE_CONCURRENCY` | 4 | Checks running at once, per process |
| `MORROW_PUBLIC_GRADE_MAX_MB` | 256 | The most the stored checks may take, in megabytes (see Storage); 16 at least, `0` for no ceiling |
| `MORROW_PUBLIC_LISTS_REBUILD_SECONDS` | 30 | The public lists and counts are built once and kept in each server process. After a change they are rebuilt behind whoever is reading, at most this often, so a new grade reaches the lists within about this long. An opt-out is applied as a list is served, within 5 seconds. `0` rebuilds inside the next read |
| `MORROW_PUBLIC_GRADE_TIMEOUT` | 5 | Per-connection timeout (s) |
| `MORROW_PUBLIC_GRADE_DEADLINE` | 25 | Whole-check deadline (s) |
| `MORROW_PUBLIC_GRADE_SELF_ADDRESSES` | "" | Extra addresses that count as this server's own |
| `MORROW_PUBLIC_API_CORS_ORIGINS` | soqlab.com, www.soqlab.com, localhost:3100 | CORS origins for `/api/public` |
| `MORROW_GIT_COMMIT` | "" | The running commit for `/api/public/build`; else `RENDER_GIT_COMMIT`, `SOURCE_COMMIT`, `GIT_COMMIT` |
| `MORROW_LEAGUE_SCAN` | 1 | Celery beat runs the league tick every 15 minutes; `0` turns it off |
| `MORROW_LEAGUE_TICK_MAX` | 20 | Domains graded per league tick (1-100) |

## Evidence routes: basis, build, deploys, manifest, league, feeds

Also under `/api/public`, also unauthenticated, GET only, same CORS policy. Tests:
`backend/test_public_instrument.py` (no network).

| Route | What it returns |
|---|---|
| `GET /basis` | The decrypt years and their source, from `services/decrypt_window.py`: `{decrypt_year_low, decrypt_year_high, source_label, source_url, basis, pq_basis, pq_source_url}`. The public grade's `exposure` and the console's per-endpoint `decrypt_window` are built from the same module, so they never quote different dates. |
| `GET /shelf-life` | Shelf-Life v0.2, how long each kind of data must stay private by jurisdiction, trimmed for the harvest clock (see "How long the data must stay private" above). CC BY 4.0, SOQLAB and contributors. |
| `GET /build` | `{commit, commit_short, source, repository, commit_url, started_at, rubric_version, python}`. `commit` comes from the first set variable of `MORROW_GIT_COMMIT`, `RENDER_GIT_COMMIT`, `SOURCE_COMMIT`, `GIT_COMMIT` and must match `^[0-9a-f]{7,40}$`; otherwise it is `null` (and `source` names nothing). It is never guessed. |
| `GET /deploys?limit=50` | The deploy transparency log, newest first: `{entries: [{seq, commit, first_seen, prev_hash, entry_hash}], head_hash, chain_ok, count, genesis_hash, hash_rule}`. `chain_ok` is computed over every row on each request. |
| `GET /manifest` | The page file list (below). |
| `GET /league` | Sector averages and their weekly trend; no site is named (below). |
| `GET /history/{domain}?detail=1` | As `/history/{domain}`, each entry also carrying `rubric_version` and the stored `result`: in full for the newest check, and for older ones until the stored checks reach their size ceiling (see Storage). At most 100 entries. |
| `GET /history/{domain}.atom` | Atom feed (RFC 4287): one entry per grade change, newest first (the first check counts as a change). Entry ids are `urn:morrow:public-grade:<domain>:<scanned_at>`. An opted-out domain is refused with 403, as in the JSON form. |

### Deploy log

At startup (`_lifespan` in app.py, once per process) the server appends a row to
`public_deploy_log` when its commit differs from the newest row's commit. Same commit, or no known
commit: nothing is written. Rows are never updated or deleted. A rollback to an older commit is a
new row.

```
entry_hash = sha256( canonical_json({"commit", "first_seen", "prev_hash", "seq"}) )   # lowercase hex
canonical_json = sorted keys, separators (",", ":"), UTF-8, no ASCII escaping
seq starts at 1; the first prev_hash is 64 zeros ("genesis_hash")
```

Anyone can recompute this from the JSON: `scripts/verify-deploy.py` does, and so can a few lines
in any language. Keep a copy of `head_hash`: an operator who rewrote the whole table could produce
a new valid chain, but not one that still contains the head you saved. Two replicas that start
together both try to write the next `seq`; the primary key lets one win, and the other re-reads
and stops because its commit is then the newest row.

The commit only appears if the platform provides it. Render sets `RENDER_GIT_COMMIT` for
Git-backed services; for images built elsewhere set `MORROW_GIT_COMMIT` (for example from
`git rev-parse HEAD` at build time).

### Page file list

```
{"format": "morrow.page-files/v1", "commit": <sha or null>, "generated_at": <ISO>,
 "files": [{"path": "/ui/<name>", "sha256": <hex>, "bytes": <int>}, ...]}      # sorted by path
```

`files` is every regular file under `backend/static/` (fonts included; dotfiles and symlinks
skipped), hashed once per process. It is not signed (an ML-DSA-signed version was built and then
dropped by decision; the commit banner, this list, the deploy log and the no-tracking readout stay).
What it lets anyone check: the pages this server sends are the bytes of a public commit. It does not
prove that the Python code running is that commit: the list is produced by the running code.
Reproducible release images (docs/REPRODUCIBLE_BUILDS.md) are how that is checked. The /trust view
hashes the files it loaded itself, in the browser, and compares them with this list.

### verify-deploy.py

```
git fetch
python scripts/verify-deploy.py --url https://morrow.soqlab.com --repo .
```

It reads `/api/public/build`, `/api/public/manifest` and `/api/public/deploys`, then: every listed
file must equal `git show <commit>:backend/static/<file>` (sha256 and size), files in the commit
that are not listed are reported, and the deploy chain is recomputed (from genesis when the whole
log is returned) with the newest entry naming the running commit. Exit 0 verified, 1 a mismatch,
2 something could not be read. Standard library and git only.

### League

`backend/league/sectors.json` (ported from the soqlab.com league) defines nine sectors. The league
list is exactly the explicit `domains` of every sector, deduplicated: 881 domains when this was
written (`list_size` reports the live number, after opt-outs). A domain's sector is its exact entry
first, then a registry-reserved suffix rule (`.gov`, `.edu`, `.ac.<cc>`, `.nhs.uk` ...); anything
else is `unclassified`. Nothing is guessed from names or content.

The ninth sector, "Space & satellites", lists the main public websites of satellite operators, launch
providers and spacecraft makers, space agencies, Earth-observation and satellite-data companies and
ground-station networks. A sector may carry one `context` line, shown on its report: for space, that
satellites keep the cryptography they were launched with for years, much of it in hardware, and their
downlinks can be recorded now and decrypted later. Only each organisation's website is graded, with the
same single TLS handshake; no satellite, ground station or radio link is contacted. Two agencies are left
out because their bare domain has no address (isro.gov.in, jaxa.jp: their sites live under `www.`), and
the league grades the bare domain.

`services/league.py` `tick(max_domains=20)` grades up to N domains whose newest attempt (a stored
grade under the current rubric, or a recorded miss) is older than 7 days, never-tried first. It
uses `public_grade.grade_one` (the same SSRF guard and timeouts) on at most 4 threads, skips
`public_check.opted_out` domains without contacting them, stores successes with
`public_grade.store` (so they appear in `/history`) and failures in `public_league_misses`. Each
tick is a row in `public_league_runs`. The Celery beat entry `league-tick-every-15m` runs it
(`MORROW_LEAGUE_SCAN=0` turns it off; `MORROW_LEAGUE_TICK_MAX` sets N). That is at most 80 domains
an hour and each domain at most once a week. Without a worker:

```
cd backend && python -m services.league --tick --max 20
python -m services.league --list      # the league list
```

`GET /league` publishes **sector averages only** (cached 60 s per process). No site is named or
ranked in public: naming and ranking organisations invites disputes that a readiness check does not
need, and any single domain can still be checked by anyone, on demand, at `/<domain>`. The old
parameters (`sector`, `q`, `sort`, `dir`, `limit`, `offset`) are accepted and ignored.

```
{"generated_at", "rubric_version", "list_size", "graded", "names_published": false,
 "sectors": [{"id", "name", "method", "sources", "count", "graded",
              "grades": {"A": n, ... "F": n}, "pq_share": <0..1, or null when nothing graded>,
              "trend": [{"week": "YYYY-MM-DD" (Monday), "graded", "grades", "pq_share"}]}],
 "last_run": {"started_at", "finished_at", "graded", "failed", "skipped"} | null}
```

`trend` gives, for each week with data (at most 26), the distribution of every listed site's latest
grade as of that week's end. Opted-out domains are left out of every count.

**Your own rank, privately.** `GET /instrument/rank` (signed in, any role; not public) returns, for
each domain the organisation has verified by DNS TXT (`services/domain_verification.py`), its newest
public grade, its sector by the same rules, and how many graded sites in that sector (all sectors
when it is unclassified) have a better, equal or worse grade. No other site is named.

### Post-quantum ready, by choice (opt-in list)

`GET /pq-ready?order=name|joined` and `GET /pq-ready.atom` publish the organisations that chose to
be listed. A domain can be listed only when its organisation verified it by DNS TXT, its newest
public grade is A or B, and an admin opted it in (`PUT /instrument/pq-ready/{domain}`
`{"listed": true|false}`, admin or owner; `GET /instrument/pq-ready` shows the organisation's own
verified domains, their state and, after a removal, why). Nothing is listed by default. Opting out
is immediate. The weekly league tick also re-grades every listed domain and then re-checks the list:
a grade below B, or a domain no longer verified, takes the entry off at once and the reason is kept
for the organisation's view. Entries are alphabetical or by date listed, never ranked. A domain
verified by two organisations appears once.

```
{"entries": [{"domain", "sector", "sector_name", "grade", "checked_at", "joined_at"}],
 "count", "order": "name"|"joined", "about"}
```

Storage: `pq_ready_listings (org_id, domain, listed, joined_at, removed_at, removed_reason, grade,
checked_at, updated_by)`, org-scoped and in the Postgres RLS plan. The public read and the weekly
re-check run in named `tenant_scope.platform_scope` blocks. Tests: `backend/test_pq_ready.py`.

### Not yet post-quantum (named list of popular sites)

`GET /not-ready?sector=` and `GET /not-ready.atom?sector=` (joins and leaves) publish popular sites
whose newest check is below B. Safeguards, all enforced in `services/not_ready.py` and tested in
`backend/test_not_ready.py`:

* **Who:** only domains from the stored Tranco list (`services/tranco.py`, top
  `MORROW_LEAGUE_TRANCO_SIZE`, default 10000, `0` turns it off; refreshed weekly from
  tranco-list.eu by the league tick). Never a domain typed into the checker, never an opted-out
  domain. A site leaves on its first check graded A or B.
* **Wording:** one measured sentence per entry with its date, e.g. `acme.com: traffic recorded
  today could be decrypted around 2035-2040 (checked 2026-11-13). Key exchange: x25519 only.`,
  plus the source of the years. No labels; a test holds every sentence to a list of banned words.
* **Order:** sector, then name. The grade is shown; entries are not ranked against each other.
* **Methodology** is in the response and on the page: rubric version, what is measured, who is
  included, and the source of 2035-2040.
* **Right of reply:** an admin of an organisation that verified the domain can attach one
  plain-text statement (at most 280 characters, control characters removed), shown dated with the
  entry: `PUT/DELETE /instrument/replies/{domain}`, audited. Table `not_ready_replies` is org-scoped
  and in the RLS plan; the public read runs in a named `platform_scope`.
* **Corrections:** `POST /corrections` `{domain, reason, contact}` stores a request in
  `public_correction_requests`, at most 5 an hour per address, and writes it to the checker's
  abuse log (`/platform/public-check/log`) for a person to read.

Coverage depends on the tick: 10,000 sites once a week need about 60 per 15-minute tick
(`MORROW_LEAGUE_TICK_MAX=60`); at the default 20, a full pass takes about three weeks.

New tables (feature store; deferred schemas `public_deploy_log`, `public_league`, `tranco`,
`not_ready` and `pq_ready`; the two org-scoped ones, `pq_ready_listings` and `not_ready_replies`,
are in the RLS plan; the rest have no organisation column): `public_deploy_log (seq, commit_sha, first_seen,
prev_hash, entry_hash)`, `public_league_misses (id, domain, scanned_at, error, detail)` and
`public_league_runs (id, started_at, finished_at, graded, failed, skipped)`.

## Vendor check, what changed, sector reports

Three public uses of the same stored grades. None of them sends anything to anyone.

### Vendor check (`/vendors`, services/vendor_check.py)

A buyer pastes or uploads (CSV or text) the domains their vendors run. Every cell or word that is a
hostname or a URL is taken; e-mail addresses, IP addresses and anything else are listed as skipped;
duplicates are removed. At most 50 domains without an account, 500 signed in
(`MORROW_VENDOR_MAX_ANON`, `MORROW_VENDOR_MAX_SIGNED_IN`); a longer list is refused with its count.

Each vendor gets the public grade: a stored grade under a day old is reused
(`MORROW_VENDOR_REUSE_SECONDS`), otherwise `public_grade.check` runs behind its SSRF guard, opt-outs,
per-domain and global budgets, concurrency cap and deadline. The list runs as a background job
(`MORROW_VENDOR_JOBS` reports at once, `MORROW_VENDOR_WORKERS` domains at a time,
`MORROW_VENDOR_JOB_DEADLINE` seconds), writing progress after every domain; a job whose runner stops
heartbeating is resumed on the next read. Budgets: `MORROW_VENDOR_IP_PER_HOUR` lists and
`MORROW_VENDOR_IP_DOMAINS_PER_DAY` domains per client address, `MORROW_VENDOR_ORG_PER_HOUR` lists per
organisation, `MORROW_VENDOR_GLOBAL_PROBES_PER_HOUR` uncached probes for everyone.

The report answers first ("12 of your 40 vendors would let today's traffic be read later. Worst:
payroll.example (RSA key exchange).") and lists vendors worst first, each linking to `/<domain>`, with
a polite note per vendor below B for the buyer to send. Its read-only link `/vendors/r/<token>` has 24
random characters (stored only hashed for anonymous reports), expires (30 days, a year for a saved
list) and can be revoked. Signed in, a list can be saved and is re-checked every `interval_days` under
the same link by the hourly Celery beat entry `morrow.vendor_recheck` (`MORROW_VENDOR_RECHECK=0` stops
it; `python -m services.vendor_check --recheck` without a worker).

    POST   /api/public/vendors/check              {"domains": "..."}  (JSON only)
    GET    /api/public/vendors/report/{token}[.csv]
    DELETE /api/public/vendors/report/{token}     X-Manage-Key: <key returned at creation>
    GET|POST /instrument/vendor-checks, GET|PATCH|DELETE /instrument/vendor-checks/{id}  (signed in)

#### Evidence packs (services/vendor_evidence.py)

For each vendor in a report that is not quantum-safe (graded C to F, newest check still below B, not
opted out), the buyer can download a signed evidence pack built only from what Morrow measured: the
public grade checks of the domain (time in UTC, check id, key-exchange group chosen, TLS versions
accepted, certificate verified, grade and rubric version), the registry's dated observations with their
permalinks `/r/<domain>/at/<id>`, the deadline for the buyer's kind of data (the board slide's logic,
services/board_slide.py `_deadline`; "Not sure" is the assumed Shelf-Life default) with its sources,
and how Morrow measures (`/about-scanner`, this document). The canonical JSON is signed with the same
Ed25519 + ML-DSA-65 keys as the quantum-safe proof, under the context `morrow.vendor-evidence.v1`, so a
proof signature can never be replayed as evidence or the reverse; check it offline against
`/.well-known/morrow-proof-keys.json` (the ZIP carries `verify.py`).

The pack comes with a proposed contract addendum (`data/vendor_addendum.json`, versioned and dated):
hybrid post-quantum key exchange (X25519MLKEM768 or an equivalent NIST-standardised ML-KEM hybrid,
NIST FIPS 203) on the named endpoints by a date the buyer chooses (defaulted from the deadline: 1
January of the last safe year, or 180 days from today when that has passed), re-verification with a
public check, and notice of crypto changes. It is a template, not legal advice, and says so; it
claims nothing about any law. Tickets need no credentials and make no calls: a GitHub "new issue"
link (kept under 8,000 characters), a Jira-importable CSV and a Markdown ticket. Morrow sends nothing.

    GET    /api/public/vendors/report/{token}/evidence/{domain}[.zip]   ?data=<kind of data> &by=YYYY-MM-DD
    GET    /api/public/vendors/report/{token}/evidence/{domain}/github?repo=owner/name   303 to GitHub
    GET    /api/public/vendors/report/{token}/evidence.zip              every vendor that needs a pack
    GET    /api/public/vendors/report/{token}/tickets.csv               Jira import, one row per vendor

### What changed (`/changes`, services/changes.py)

Grades crossing the line at B, from stored grades only, with the "Not yet post-quantum" naming rules:
a domain is named only when it is a Tranco popular site (or its verified owner listed it as
post-quantum ready, shown only as "listed"), never when it opted out. The named sector lists of the
league appear only as weekly counts per sector. A first grade is not a change. Owners' replies are
shown with their entries. `GET /api/public/changes[.atom|.rss]?sector=`.

### Sector reports (`/report`, `/report/<sector>`, services/sector_report.py)

Per league sector: the share graded A or B, the weekly trend (each site's newest grade as of each
week's end), the comparison with the week closest to 91 days earlier, the grade distribution, the
sample (listed, graded, not reachable, not graded yet, opted out and left out), the method, what is
not measured, and an "as of" time. No site is named. `GET /api/public/report[/<sector>[.csv]]`; plain
versions at `/plain/report` and `/plain/changes`. The read routes allow
`MORROW_PUBLIC_REPORTS_IP_PER_MINUTE` (60) requests a minute per address.

## Watch mode, claims and the scanner's name

### The scanner says who it is

Every HTTP request the grade (`HEAD /`) and the outside-service check (`GET /`) send carries
`User-Agent: MorrowPQCheck/1.0 (+https://morrow.soqlab.com/about-scanner)` and a descriptive
`X-Morrow-Check` header naming the host's own result page (`<base>/<host>`) and the opt-out. There is
no `From` header: nobody is written to. `/about-scanner` (instrument view, `/plain/about-scanner`
without script, `GET /api/public/scanner` as JSON) says what is sent, how often, with this server's
live settings, and how to opt out (`/abuse`, or the owner's own button after a claim).

### Watching

A signed-in person presses **Watch this domain** on `/<domain>`. The Celery beat entry
`watch-tick-every-15m` (`morrow.watch_tick`) re-checks watched domains whose last check is older than
the interval, with `public_grade.grade_one` (SSRF guard, pinned address, opt-outs) and
`third_party.run`; a domain watched by many people is checked once. A change is the handshake
becoming or stopping being post-quantum, the grade moving, a certificate change that moved the grade
or stopped verifying, or an outside service switching key exchange (or a new classical one). Each
change is one answer-first sentence, e.g. "statements.example.com became post-quantum ready on
Tue 14 Nov — the handshake now uses X25519MLKEM768.", delivered to every watcher:

* the in-app list on `/watching` and on the domain page;
* browser push (Web Push, VAPID + RFC 8291 aes128gcm, services/web_push.py), only to known push
  services on 443 behind the webhook SSRF guard;
* the person's own Slack or generic JSON webhooks (validated and sent by services/alert_routing,
  targets sealed with the vault key);
* a private Atom feed, `GET /api/public/watch-feed/<token>.atom` (32 random bytes; only the SHA-256 is
  stored; a new address ends the old one).

Never email.

### Claims

`POST /instrument/claims/<domain>` gives the existing DNS record (services/domain_verification:
`_morrow-verify.<domain> TXT morrow-verify=<token>`), `POST /instrument/claims/<domain>/check` reads it
live and claims. One organization holds a claim while its record stays published; when it is gone the
claim moves. A claim turns watching on, shows the fix plan, the public reply
(`PUT /instrument/replies/<domain>`), the owner's own opt-out, and "Talk to SOQLAB about migrating"
(a `mailto:` draft to `MORROW_SALES_CONTACT`, default contact@soqlab.com, sent from the owner's own mail
app). `GET /api/public/claim/<domain>` says whether a domain is claimed and since when, never by whom.

### The live safe badge

The organization holding a claim can turn on a badge (`PUT /instrument/claims/<domain>/badge`, admin;
`GET` shows the snippet, `DELETE` turns it off) and paste one line on its own site:

    <a href="https://morrow.soqlab.com/r/<domain>/proof"><img src="https://morrow.soqlab.com/api/public/safe-badge/<domain>.svg"
       alt="Morrow quantum-safety check for <domain>" height="20" referrerpolicy="no-referrer"></a>

`GET /api/public/safe-badge/<domain>.svg` reads "Quantum-safe | verified <date>" only while the badge
is on, the claim is still held by the organization that turned it on, and Morrow's newest stored
check is at most 48 hours old, grade A or B, with a post-quantum key exchange. Otherwise it reads
"Morrow | quantum check" and claims nothing; it never says "not safe" on the owner's site, and an
opted-out domain is always neutral. The watch tick re-checks every badged domain at least every 24
hours, watched or not, with the same guarded probe, per-tick limit and scanner User-Agent. Serving
the image never contacts the domain: stored data only, cached in memory for 5 minutes and dropped
as soon as a new check is stored; `Cache-Control: public, max-age=3600`, `Cross-Origin-Resource-Policy:
cross-origin`, no cookies, no script, nothing loaded from elsewhere. It skips the per-organization
rate limit and the traffic monitor (`app._is_embed_path`). `GET /api/public/safe-badge/<domain>` gives
the same answer as JSON with `safe_since`, and `/api/public/claim/<domain>` includes it, so the
domain page states the same thing. The badge links to the signed quantum-safe proof, `/r/<domain>/proof`
(Make it safe), built from the same stored checks. `safe_badges` is org-scoped and in the RLS plan.

| Variable | Default | Meaning |
|---|---|---|
| `MORROW_WATCH_SCAN` | 1 | Celery beat runs the watch tick every 15 minutes; `0` turns it off |
| `MORROW_WATCH_INTERVAL_HOURS` | 24 | Re-check a watched domain after this long (1-168) |
| `MORROW_WATCH_TICK_MAX` | 10 | Domains re-checked per tick (1-50) |
| `MORROW_WATCH_MAX_PER_USER` | 25 | Domains one person can watch (1-200) |
| `MORROW_WATCH_THIRD_PARTY` | 1 | Also re-check the outside services; `0` checks the domain only |
| `MORROW_VAPID_PRIVATE_KEY` | "" | P-256 private key for Web Push: base64url of the 32-byte scalar or a PEM. Unset: push is off and the page says so |
| `MORROW_VAPID_PUBLIC_KEY` | derived | Optional; must match the private key |
| `MORROW_VAPID_SUBJECT` | `<base>/about-scanner` | Contact sent to push services (`https://` or `mailto:`) |
| `MORROW_WEB_PUSH_HOSTS` | "" | Extra push-service host suffixes (comma separated) |
| `MORROW_SALES_CONTACT` | contact@soqlab.com | Address the owner's "Talk to SOQLAB" draft goes to |

To make VAPID keys: `npx web-push generate-vapid-keys` (the private key goes in
`MORROW_VAPID_PRIVATE_KEY`, the public key optionally in `MORROW_VAPID_PUBLIC_KEY`).

Tables (feature store, deferred schema `watch`): `watch_domains`, `watch_events`,
`watch_push_subscriptions`, `watch_channels`, `watch_feed_tokens` and `domain_claims` are org-scoped
(`org_id`, in the RLS plan); `watch_domain_state` (the last answer per domain) has no organisation.
