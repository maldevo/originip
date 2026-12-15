# OriginIP 2.0

**Evidence-based origin-exposure assessment for CDN/WAF-fronted domains.**

OriginIP collects candidate addresses from DNS, certificate transparency,
passive-DNS vendors, asset inventories, mail infrastructure and an
operator-supplied certificate dataset. It records where every observation came
from, separates discovery from authorized validation, and reports what is
actually supported by evidence.

It does **not** prove that a CDN/WAF can be bypassed. A `VALIDATED` result means
the configured checks passed under an explicit allowlist. A discovered address
is a hypothesis.

Developed by [@Maakthon](https://x.com/Maakthon).

---

## Quick start

```bash
git clone https://github.com/maldevo/originip.git
cd originip

# Option A (recommended): install once, then use the `originip` command.
python3 -m pip install .

# Option B: no install — run from the folder with python3.
# python3 -m pip install -r requirements.txt

# Passive discovery (default): no target HTTP request, no candidate connection.
originip passive -u https://example.com
# ...or without installing:
python3 OriginIP.py passive -u https://example.com

# JSON on stdout, diagnostics on stderr.
originip passive -u https://example.com --json

# Active validation: requires authorization and an allowlist.
originip scan -u https://example.com \
  --authorized --allow-ip 1.1.1.1 --report
```

Shortcut with `make`: `make install`, then
`make run TARGET=https://example.com` (or `make passive TARGET=...`).

The legacy invocation `OriginIP.py -u <url>` is preserved and maps to
`scan`. Without `--authorized`, it runs in passive mode.

## Progress while it works

Progress is shown on **stderr** by default, so it never mixes with the candidate
table or `--json` output. Example:

```text
[originip] Starting passive discovery for example.com
[originip] Selected 12 provider(s)
[originip] Running 11 discovery provider(s)
[originip] Provider dns finished in 0.2s (2 observation(s), 0 error(s))
[originip] Provider crtsh finished in 1.4s (8 observation(s), 0 error(s))
[originip] Checking CDN/WAF ownership signals for 5 candidate(s)
[originip] Discovery finished: 5 candidate(s), 14 observation(s), 2.1s
[originip] Writing 2 JSON files to results
[originip] Done: 2 file(s) written
```

`--quiet` suppresses the candidate list and progress. `--no-progress` suppresses
only the progress stream. `--verbose` adds provider diagnostics and per-candidate
evidence after the run.

## Why the output is short

The default terminal view shows only potential candidates:

```text
OriginIP 2.0.0 — potential origin candidates
Target: example.test
Mode: passive

IP ADDRESS                                 CONFIDENCE EVIDENCE
----------------------------------------------------------------------------------------------------
1.1.1.1                                    HIGH       3 signals: dns_current, http_content, tls_certificate; active checks passed
8.8.8.8                                    MEDIUM     2 signals: dns_historical, passive_dns
9.9.9.9                                    SINGLE     1 signal: search_engine (needs corroboration)
208.67.222.222                             SINGLE     1 signal: dns_historical (needs corroboration)

4 potential candidate(s) shown.
1 candidate(s) hidden as CDN/WAF edge or unsupported.
Confidence is a heuristic evidence level, not a probability. A discovered address is not necessarily an origin.

```

Use `--verbose` for provider diagnostics and per-candidate evidence, `--json`
for the full run document, `--output-file PATH` for an explicit copy,
`--no-progress` to keep the progress stream quiet, and `--quiet` for scripts.

## Techniques

Passive, default-on discovery:

- current DNS (A/AAAA/CNAME);
- curated subdomain labels (`origin`, `direct`, `backend`, ...);
- split-DNS siblings next to a CDN-fronted `www` or apex;
- SPF addresses and MX targets;
- non-SPF TXT address literals;
- crt.sh and Cert Spotter certificate hostnames;
- URLScan, AlienVault/OTX and DNS-history sources;
- Shodan, ViewDNS, SecurityTrails, VirusTotal, Chaos, FullHunt, ZoomEye and
  GreyNoise when their keys are configured.

Opt-in:

- `--email-file message.eml` — parse only the `Received:` headers of a file you
  already possess. No mailbox access, no upload, no body storage.
- `--ct-dataset FILE` or `--ct-dataset-url URL` — a kaeferjaeger-style
  certificate-to-IP dataset. Remote files are cached with a TTL and a size
  limit. The full 640 MB mirror is never downloaded silently.
- `--subdomain-wordlist FILE` — engagement-specific labels.

Authorized validation:

- scope and authorization re-check;
- reverse DNS;
- TLS certificate CN/SAN with the associated hostname as SNI;
- an observation-only SNI comparison: the certificate presented with the
  associated hostname as SNI is compared with the certificate presented with
  no SNI at all, to show whether certificate selection depends on SNI. It does
  not change the candidate state or confidence. Disable it with
  `--no-sni-check`;
- HTTP content comparison with the associated hostname as `Host`.

The validator does not scan ranges, try arbitrary Host headers, bypass access
controls or exploit services.

## Commands

| Command | Purpose |
|---|---|
| `scan` | Discovery plus authorized validation when `--authorized` and an allowlist are present; otherwise discovery-only. |
| `passive` | Discovery only; makes no target or candidate HTTP requests. |
| `validate` | Validate candidates from an existing run JSON under a new scope. |
| `export` | Rewrite the two JSON outputs for an existing run document. |
| `report` | Generate a Markdown research report. |
| `show` | Show all evidence and checks for one candidate. |
| `compare` | Compare two runs without claiming that missing means fixed. |
| `providers` | List providers, key status and evidence classes. |
| `version` | Show tool, schema and Python versions. |

Useful flags:

```text
--json                 full run document on stdout only
--output-file PATH     write the run document to PATH
--verbose              provider diagnostics and per-candidate evidence
--quiet                no human-readable table
--report               Markdown report
--results-dir DIR      directory for the two JSON files
--providers a,b        run only these providers ('all' or 'default' also work)
--exclude-providers a  skip providers
--no-subdomains        disable curated subdomain labels
--no-splitdns          disable split-DNS analysis
--no-txtleak           disable TXT address discovery
--no-favicon           disable favicon fetching
--no-waf               skip WAF/CDN header detection
```

## Choosing providers

`--providers` takes a comma-separated list of provider names. Two keywords are
accepted:

- `--providers default` — the normal automatic selection (keyless providers plus
  any provider whose key is configured);
- `--providers all` — every registered provider.

Run `python OriginIP.py providers` for the full list with key status, whether
each one is on by default, and what it collects. Names are also listed at the
bottom of `python OriginIP.py scan --help`. An unknown name stops the run with a
"did you mean" message instead of being silently ignored.

```bash
# only DNS and certificate transparency
python OriginIP.py -u example.com -p dns,crtsh

# everything except the noisy scan engines
python OriginIP.py -u example.com -p all --exclude-providers shodan,zoomeye
```

## API keys

Keys are optional. A missing key disables the provider; it is not an error.
Environment variables take precedence over `APIs.conf`.

| Provider | Key name | Environment variable |
|---|---|---|
| Shodan | `shodan` | `ORIGINIP_SHODAN_KEY` |
| ViewDNS | `viewdns` | `ORIGINIP_VIEWDNS_KEY` |
| SecurityTrails | `securitytrails` | `ORIGINIP_SECURITYTRAILS_KEY` |
| VirusTotal | `virustotal` | `ORIGINIP_VIRUSTOTAL_KEY` |
| AlienVault/OTX | `alienvault` | `ORIGINIP_ALIENVAULT_KEY` |
| WhoIsFreaks | `whoisfreaks` | `ORIGINIP_WHOISFREAKS_KEY` |
| Chaos | `chaos` | `ORIGINIP_CHAOS_KEY` |
| FullHunt | `fullhunt` | `ORIGINIP_FULLHUNT_KEY` |
| ZoomEye | `zoomeye` | `ORIGINIP_ZOOMEYE_KEY` |
| GreyNoise | `greynoise` | `ORIGINIP_GREYNOISE_KEY` |
| Censys | `censys` | `ORIGINIP_CENSYS_KEY` (reserved; no Censys provider yet) |
| Cert Spotter | `certspotter` | `ORIGINIP_CERTSPOTTER_KEY` (optional; keyless tier works) |

Copy `APIs.conf.example` to `APIs.conf` (a plain `key=value` file,
git-ignored). Do not commit real keys. The run
record stores only redacted key status, never secret values.

## Authorization and scope

Active validation requires **all** of:

1. `--authorized`;
2. `--allow-ip`, `--allow-cidr` or `--allow-all-candidates`;
3. a candidate hostname already associated with the address, or an additional
   in-scope `--validate-hostname`.

Private, loopback, link-local, multicast and reserved addresses are blocked
unless `--allow-private` is set for a lab you control. The candidate hostname
is the only `Host`/SNI value used. The SNI comparison sends that same hostname
once and then omits SNI entirely; it never substitutes another hostname. There
is no IP-range scanning and no arbitrary Host probing.

Use OriginIP only on assets you own or have written permission to test.

## Output and artifacts

Every run writes exactly two JSON files per target:

- `<target>-run.json` — the complete run document: target, configuration,
  timestamped observations, evidence classes, CDN assessment, validation
  checks, provider stats and a configuration hash;
- `<target>-candidates.json` — a short candidate list with one entry per
  address (`ip`, `state`, confidence, CDN verdict, hostnames, evidence
  classes, observation count and validation status). The full observation log
  stays in `-run.json`.

The filenames are stable for a target, so a new run overwrites the previous two
files. Use `--output-file PATH` to keep a copy of the full run elsewhere, and
`--report` for a Markdown report.

The JSON is versioned (`schema_version`), validated on load, and contains
timestamped observations, evidence classes, references, CDN assessment,
validation checks, provider stats and a configuration hash. The report is
generated from the recorded data; it does not estimate success probabilities.

## Research methodology

The short version: discovery and validation are separate; evidence classes are
counted once and related classes are scored once per group; strong CDN evidence prevents a `VALIDATED` state; and an empty
result is never proof of absence.

## Installation

```bash
python3 -m pip install .
```

This installs the dependencies (`requests`, `dnspython`, `pyOpenSSL`) and the
`originip` command. Requires Python 3.10+. API keys are optional — see
`APIs.conf.example` (`cp APIs.conf.example APIs.conf`, git-ignored).

## Limitations

- Upstream data can be stale, shared or wrong.
- CDN range snapshots are necessarily incomplete.
- Certificate Transparency gives hostnames, not serving IPs.
- SPF, MX and email headers describe mail infrastructure, not web origins.
- Validation can be consistent with an origin without proving a bypass.
- The confidence score is a heuristic review order, not a calibrated
  probability.
- A missing candidate may reflect a provider outage or missing key.

## Responsible use

Prefer passive mode for talks and screenshots. Redact targets, addresses, keys
and email contents. Do not upload operator-supplied `.eml` files or datasets
without permission. Do not use the tool for range scanning, access-control
bypass or exploitation. Report a validated hypothesis as a hypothesis, not as
a demonstrated breach.

## License

MIT. See [`LICENSE`](LICENSE).
