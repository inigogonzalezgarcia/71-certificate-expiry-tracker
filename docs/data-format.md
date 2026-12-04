# Data format

Up to four CSV files and a `settings.json` in one folder. At least one of `tls.csv` and `appcreds.csv` is needed; the
others add the internal PKI and the owners. Column names are forgiving (the aliases below, any case), the delimiter can
be a comma or a semicolon, and UTF-8 or UTF-16 files both work. Dates can be `2027-01-15 12:00:00`, ISO 8601, `15/01/2027`
or OpenSSL's `Jan 15 12:00:00 2027 GMT`.

## tls.csv: the certificate on each endpoint

`scripts/scan_tls.py` writes it from a list of hosts.

| Column | Aliases | What |
|---|---|---|
| Host, Port | Hostname, Endpoint | The endpoint; the port defaults to 443 |
| Service, Owner | Application | What runs there and who renews its certificate |
| Subject, SANs | CommonName, SubjectAltNames, DnsNames | The names in the certificate (SANs separated by `;`) |
| Issuer | | Who issued it |
| NotBefore, NotAfter | ValidFrom, ValidTo, Expires | Its validity |
| KeyAlgorithm, KeyBits, SignatureAlgorithm | KeySize, SigAlg | RSA or EC, the key size, and e.g. `sha256WithRSAEncryption` |
| ChainValid | ChainOk, Trusted | Whether the chain and the name validated for a client |
| Thumbprint | Fingerprint, SHA1 | Identifies the same certificate on several endpoints |
| AutoRenew | Automated, Acme | `yes` when ACME or autoenrollment renews it |
| Public | InternetFacing, External | `yes` for endpoints reached from the internet |

## appcreds.csv: Entra ID app credentials

`scripts/export_entra_credentials.py` writes it from Microsoft Graph (Application.Read.All).

| Column | Aliases | What |
|---|---|---|
| App, AppId | Application, DisplayName, ClientId | The app |
| Kind | Type, CredentialType | Secret (Password), Certificate, or SAML signing |
| Name | Hint, KeyId, Description | The credential's description |
| Start, End | StartDateTime, EndDateTime | Its validity |
| Owners | Owner | The app's owners, separated by `;`; empty means none |

A credential whose app already has a newer one of the same kind, valid beyond `amber_days`, counts as rotated and is
not flagged.

## pki.csv: the internal PKI

`scripts/export_adcs.ps1` writes it from an AD CS CA with `certutil -view`.

| Column | Aliases | What |
|---|---|---|
| CA | CertificationAuthority | The CA |
| Kind | Type | `CA` for a CA's own certificate, `Issued` for what it issued |
| Template, Subject | CertificateTemplate, CommonName | The template and the certificate's name |
| NotBefore, NotAfter | ValidFrom, ValidTo | Its validity |
| Status | Disposition | Issued or Revoked |
| AutoEnroll | Autoenrollment | `true` when autoenrollment or Intune renews it |

Issued certificates are reviewed by template and do not count in the score.

## owners.csv

Match, Service and Owner: a host, app or subject containing `Match` gets that service and owner when it has none.

## settings.json

| Setting | Default | What |
|---|---|---|
| organisation, review | | Title and date of the review |
| red_days, amber_days | 14, 45 | Expiring within these many days: RED, AMBER |
| auto_red_days | 7 | A certificate renewed automatically this close to its end: the renewal is failing (RED) |
| ca_red_days, ca_amber_days | 180, 365 | For CA certificates |
| secret_max_days | 730 | Client secrets valid for longer than this |
| min_rsa_bits, min_ec_bits | 2048, 256 | Smallest keys accepted |
| wildcard_hosts | 5 | One wildcard certificate on this many endpoints |
| stampede, horizon_days | 6, 90 | This many manual renewals in one week, looking this far ahead |
| score_amber, score_red, previous_score | 90, 75, none | Status limits and the trend |
| owners | pki, identity, services | Who owns each kind of finding when an item has no owner |

## The checks

| Area | Code | When | Severity |
|---|---|---|---|
| Expiry | EXPIRED | Already expired (and not replaced) | RED, due today |
| Expiry | EXPIRING | Ends within `red_days` / `amber_days`; automatic renewals only within `auto_red_days` | RED / AMBER |
| TLS endpoints | CHAIN-BROKEN, NAME-MISMATCH | The chain does not validate; the host is not among the certificate's names | RED if public, AMBER otherwise |
| TLS endpoints | WEAK-CRYPTO | RSA under 2048 bits, EC under 256, or a SHA-1 signature | AMBER |
| TLS endpoints | WILDCARD-SPREAD | The same wildcard certificate on `wildcard_hosts` endpoints or more | AMBER |
| Entra ID apps | LONG-LIVED-SECRET, NO-OWNER | Secrets valid for years; apps with credentials and no owner | AMBER |
| Internal PKI | CA-EXPIRING | A CA certificate within `ca_red_days` / `ca_amber_days` of its end | RED / AMBER |
| Internal PKI | TEMPLATE-MANUAL | Certificates of a template renewed by hand that end within `amber_days` | AMBER |
| Ownership and the calendar | NO-OWNER, RENEWAL-STAMPEDE | TLS certificates with no owner; too many manual renewals in one week | AMBER |

A certificate installed on several endpoints (same thumbprint) is one renewal: one EXPIRING finding and one entry in the
calendar. RED findings are due in 6 days and AMBER in 24, at 17:00, unless the table says otherwise.

## The score

The share of tracked items (TLS certificates per endpoint, app secrets and certificates, SAML signing certificates and
CA certificates) with no finding. The status is RED with any red finding or a score below `score_red`, AMBER with any
amber finding or a score below `score_amber`, and GREEN otherwise.
