# Checks and severities

All rules emit a stable `WEB-*` ID, bounded signature-only evidence, severity,
confidence, rationale, and remediation. Titles, descriptions, and remediation text live
in the immutable catalogue in `src/checks/registry.py`.

## Passive HTTP and content rules

| Rule ID | Severity |
| --- | --- |
| `WEB-HEADER-HSTS-MISSING` | MEDIUM |
| `WEB-HEADER-HSTS-WEAK` | LOW |
| `WEB-HEADER-CSP-MISSING` | MEDIUM |
| `WEB-HEADER-CSP-UNSAFE` | MEDIUM |
| `WEB-HEADER-NOSNIFF-MISSING` | LOW |
| `WEB-HEADER-FRAMING-MISSING` | MEDIUM |
| `WEB-HEADER-REFERRER-POLICY-MISSING` | LOW |
| `WEB-HEADER-REFERRER-POLICY-WEAK` | LOW |
| `WEB-HEADER-PERMISSIONS-POLICY-MISSING` | INFO |
| `WEB-HEADER-COOP-MISSING` | INFO |
| `WEB-HEADER-COEP-MISSING` | INFO |
| `WEB-HEADER-CORP-MISSING` | INFO |
| `WEB-HEADER-CACHE-SENSITIVE` | LOW |
| `WEB-HEADER-DISCLOSURE` | LOW |
| `WEB-COOKIE-SECURE-MISSING` | MEDIUM |
| `WEB-COOKIE-HTTPONLY-MISSING` | LOW |
| `WEB-COOKIE-SAMESITE-MISSING` | LOW |
| `WEB-COOKIE-SAMESITE-NONE-INSECURE` | LOW |
| `WEB-COOKIE-PREFIX-INVALID` | LOW |
| `WEB-COOKIE-DOMAIN-BROAD` | LOW |
| `WEB-CORS-WILDCARD` | INFO |
| `WEB-CORS-WILDCARD-CREDENTIALS` | LOW |
| `WEB-TRANSPORT-HTTPS-DOWNGRADE` | MEDIUM |
| `WEB-TRANSPORT-REDIRECT` | INFO |
| `WEB-TRANSPORT-CROSS-HOST-REDIRECT` | LOW |
| `WEB-TRANSPORT-REDIRECT-BLOCKED` | LOW |
| `WEB-CONTENT-DIRECTORY-LISTING` | MEDIUM |
| `WEB-CONTENT-DEBUG-ERROR` | MEDIUM |
| `WEB-CONTENT-INTERNAL-ADDRESS` | LOW |
| `WEB-CONTENT-INSECURE-FORM` | MEDIUM |
| `WEB-CONTENT-MIXED-ACTIVE` | MEDIUM |
| `WEB-CONTENT-SECRET` | HIGH |
| `WEB-CONTENT-SECURITY-TXT-MISSING` | INFO |
| `WEB-CONTENT-SECURITY-TXT-INVALID` | INFO |
| `WEB-CONTENT-SECURITY-TXT-EXPIRED` | INFO |

## Active rules

These rules run only with `--active`. See [SAFETY.md](SAFETY.md) for the exact requests
and signature requirements.

| Rule ID | Severity |
| --- | --- |
| `WEB-ACTIVE-TRACE-REFLECTION` | MEDIUM |
| `WEB-ACTIVE-UNSAFE-METHODS` | LOW |
| `WEB-ACTIVE-ENV-EXPOSED` | HIGH |
| `WEB-ACTIVE-GIT-EXPOSED` | HIGH |
| `WEB-ACTIVE-SERVER-STATUS-EXPOSED` | MEDIUM |
| `WEB-ACTIVE-CONFIG-BACKUP-EXPOSED` | HIGH |
| `WEB-ACTIVE-OPEN-REDIRECT` | MEDIUM |

## TLS rules

| Rule ID | Severity |
| --- | --- |
| `WEB-TLS-PROTOCOL-SSL-2` | CRITICAL |
| `WEB-TLS-PROTOCOL-SSL-3` | HIGH |
| `WEB-TLS-PROTOCOL-1-0` | HIGH |
| `WEB-TLS-PROTOCOL-1-1` | MEDIUM |
| `WEB-TLS-CERTIFICATE-UNTRUSTED` | HIGH |
| `WEB-TLS-CERTIFICATE-EXPIRED` | HIGH |
| `WEB-TLS-CERTIFICATE-EXPIRING` | MEDIUM |
| `WEB-TLS-CERTIFICATE-WEAK-KEY` | HIGH |
| `WEB-TLS-CERTIFICATE-SHA1` | HIGH |
| `WEB-TLS-COMPRESSION` | MEDIUM |
| `WEB-TLS-WEAK-CIPHER` | HIGH |
| `WEB-TLS-PQC-KEX-MISSING` | LOW |
| `WEB-TLS-PQC-KEX-NOT-PREFERRED` | LOW |
| `WEB-TLS-FALLBACK-SCSV-MISSING` | LOW |
| `WEB-TLS-INSECURE-RENEGOTIATION` | HIGH |
| `WEB-TLS-CLIENT-RENEGOTIATION-DOS` | HIGH |
| `WEB-TLS-HEARTBLEED` | CRITICAL |
| `WEB-TLS-CCS-INJECTION` | CRITICAL |
| `WEB-TLS-ROBOT` | CRITICAL |

### Post-quantum readiness

Every HTTPS target gets a post-quantum TLS probe (`src/pqc.py`). It works like the
AWS Config PQC-readiness rules, but from the outside. Neither the linked OpenSSL nor
SSLyze's nassl can offer ML-KEM groups. The probe therefore sends a hand-built TLS 1.3
ClientHello that lists key-exchange groups but carries no key share. The server must
answer with a HelloRetryRequest naming its chosen group, or with an alert. The probe
closes the connection after that first server message, so no key material exists and
no application data is sent. It uses at most four handshakes per target, all through
the same pinned, admitted connector that SSLyze uses:

1. Baseline: x25519, secp256r1, secp384r1, secp521r1. Decides whether TLS 1.3 exists
   and whether the endpoint answers the probe at all.
2. Hybrid: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 (IANA codepoints
   0x11EC, 0x11EB, 0x11ED). A TCP reset here is retried once; a second reset after a
   successful baseline counts as a rejection (`reset-after-hello`), because some
   servers and middleboxes reset instead of sending an alert.
3. Preference (if 2 succeeded): the accepted hybrid group plus the classical groups, to
   see what an ordinary client is given. Otherwise it checks the withdrawn pre-standard
   X25519Kyber768Draft00 group (0x6399), which modern clients no longer offer.

| Status | Meaning | Finding |
| --- | --- | --- |
| `PQ_PREFERRED` | Hybrid ML-KEM accepted and chosen over classical | none |
| `PQ_SUPPORTED` | Hybrid ML-KEM accepted, classical chosen when both are offered | `WEB-TLS-PQC-KEX-NOT-PREFERRED` |
| `CLASSICAL_ONLY` | TLS 1.3 with classical key exchange only | `WEB-TLS-PQC-KEX-MISSING` |
| `NO_TLS13` | TLS 1.2 or lower; hybrid key exchange requires TLS 1.3 | `WEB-TLS-PQC-KEX-MISSING` |
| `INCONCLUSIVE` | Baseline refused or reset, timeout, or a protocol violation | none; both rules `failed` |

`scan --pqc-only` (or `scripts/scan-list.sh --pqc-only`) runs this probe alone, without
HTTP checks or the SSLyze inventory; see
[CLI.md](CLI.md#post-quantum-readiness-only-and-summary-output).

The finding is withheld unless the evidence is conclusive. A rejected hybrid hello
counts only when the classical baseline was accepted on the same endpoint. Each rule
carries its own execution state, so an inconclusive probe never resolves an open
finding by absence.

The report also records the leaf certificate's key and signature algorithm, e.g.
`RSA-2048` and `sha256WithRSAEncryption`, flagged quantum-vulnerable. That is
migration-planning inventory, not a finding: public CAs do not issue ML-DSA
certificates yet, so nothing is actionable today. Symmetric suites are not judged.
AES-128 and AES-256 both remain acceptable against quantum attacks under NIST guidance.

INFO/LOW items are hardening or review signals. MEDIUM identifies meaningful security
weaknesses. HIGH identifies likely serious exposure or deprecated controls. CRITICAL is
reserved for obsolete protocol support or a known TLS vulnerability probe reporting a
vulnerable endpoint. Lower-confidence heuristic findings are explicitly marked in the
machine reports and require contextual validation.

## Component vulnerability matching

Detected, exact component versions are compared offline with a small reviewed advisory
catalogue. Matches become normal findings (including CVE, affected version evidence,
and remediation), so terminal/JSON/SARIF/HTML, MariaDB, and SecMan output all use the
same record. Unknown versions do not produce vulnerability claims.

## Explicit discovery and external scanners

`--crawl` follows public GET links and optional literal OpenAPI GET paths under an
origin allowlist and strict page/depth/request limits. Passive checks are applied to
each collected HTML response. `--ai-agent --active` lets OpenRouter select and sequence
the reviewed active probes above; the deterministic matchers still decide findings.

`--dirbuster` enables a fixed, non-recursive path allowlist only after an HTTP 200 root
response. `--external-scanner nuclei` and `--external-scanner nikto` invoke optional
locally installed tools with non-destructive profiles. Both are disabled by default and
run only on HTTP 200 targets. External output is normalized into the same finding model;
temporary native output is removed after parsing.
