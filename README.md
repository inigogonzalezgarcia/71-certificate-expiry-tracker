# Certificate Expiry Tracker

The question for the review once a month: what expires in the next weeks, who renews it, and will anything break
before they do? It reads the TLS certificates on the endpoints, the secrets, certificates and SAML signing
certificates of the Entra ID apps, and the internal PKI, and puts together:

- **Expiry:** what has already expired, what ends in two weeks or in the next 45 days, and automatic renewals (ACME, autoenrollment) that should have happened and did not. A certificate installed on several hosts is one renewal, and an app credential whose replacement is already in place is left alone.
- **TLS endpoints:** chains that do not validate, host names the certificate does not cover, RSA 1024 and SHA-1, and one wildcard certificate (and its private key) copied to many hosts.
- **Entra ID apps:** client secrets that live for years, and apps with credentials that nobody owns.
- **Internal PKI:** a CA certificate near its end, and templates still renewed by hand.
- **Ownership and the calendar:** TLS certificates with no owner, and weeks with too many manual renewals at once.

Every finding has an owner and a due date, the share of certificates and credentials with no finding is the
**score**, the choices (renew what expires now, fix the chains and the names, plan the CA renewal, reissue the weak
ones, give apps owners and short-lived credentials, book and automate the coming renewals) become **decisions**, and
`cert-pack.md` is the page for the review, with the renewal calendar week by week.

Python 3.10+, standard library only. It runs with fictional demo data out of the box. Read-only exporters: a TLS scanner
in Python, a Microsoft Graph export for the app credentials, and a `certutil` export for AD CS.

It sits next to [20-entra-sso-app-audit](https://github.com/inigogonzalezgarcia/20-entra-sso-app-audit), for the
enterprise apps and their single sign-on, [62-conditional-access-policy-review](https://github.com/inigogonzalezgarcia/62-conditional-access-policy-review),
for the sign-in policies, and [03-entra-id-hygiene-audit](https://github.com/inigogonzalezgarcia/03-entra-id-hygiene-audit),
for the directory as a whole.

![Report generated from the demo data](docs/report.webp)

## Why

Certificates rarely fail because nobody knew they expire. They fail because:

- the reminder went to the person who ordered the certificate three years ago;
- the ACME client stopped renewing when someone changed the firewall in front of the challenge;
- the wildcard certificate is on six servers and only four were updated;
- a payroll connector's client secret ends on a Thursday, and nobody owns the app in Entra ID;
- the issuing CA's own certificate ends in April, and new certificates are already being cut short.

The review reads the endpoints, the apps and the PKI together, and turns them into a short list of decisions and a
calendar. The limits are in `settings.json`; the rules are in `certexpiry/checks.py`.

## What it checks

| Area | Code | Finding | Severity |
|---|---|---|---|
| Expiry | EXPIRED, EXPIRING | Expired; ends within 14 days; within 45 days; an automatic renewal that has not happened | RED / AMBER |
| TLS endpoints | CHAIN-BROKEN, NAME-MISMATCH | The chain does not validate; the host is not in the certificate | RED if public, AMBER otherwise |
| TLS endpoints | WEAK-CRYPTO, WILDCARD-SPREAD | Small keys or SHA-1; one wildcard on many hosts | AMBER |
| Entra ID apps | LONG-LIVED-SECRET, NO-OWNER | Secrets valid for years; apps with no owner | AMBER |
| Internal PKI | CA-EXPIRING | A CA certificate within 6 months (RED) or a year (AMBER) of its end | RED / AMBER |
| Internal PKI | TEMPLATE-MANUAL | A template renewed by hand with certificates ending soon | AMBER |
| Ownership and the calendar | NO-OWNER, RENEWAL-STAMPEDE | TLS certificates with no owner; too many manual renewals in one week | AMBER |

The limits are this tool's example of an organisation's own, not a standard. [docs/data-format.md](docs/data-format.md) has every rule, column, setting and how the score is calculated.

## Outputs

| File | What |
|---|---|
| `report.html` | Score with its trend, tiles, decisions, every finding by area, the renewal calendar, every item with a finding |
| `cert-pack.md` | One page for the review: result, decisions, red and amber findings, the renewal calendar, headlines |
| `certificates.csv` | Each certificate or credential with its kind, service, owner, end date, days left, automatic renewal, issuer and findings |
| `renewal-calendar.csv` | The manual renewals of the next 90 days, week by week |
| `findings.csv`, `actions.csv` | Every finding with severity, owner and due date; the same as actions with a reference and a done column |

## Try it

```bash
git clone https://github.com/inigogonzalezgarcia/71-certificate-expiry-tracker.git
cd 71-certificate-expiry-tracker
python -m certexpiry demo
```

Open `output/report.html` and `output/cert-pack.md`.

### The demo data

The demo is a made-up food wholesaler, Northwind Traders, with offices in Madrid and Bilbao and two warehouses,
reviewing its certificates on Friday 4 December 2026: 34 TLS endpoints, 15 credentials of 14 Entra ID apps, and an
internal PKI with an offline root, one issuing CA and 62 certificates it issued.

Everything is fictional: the company, the hosts, the names and the figures. The problems are placed on purpose:

- **Expiry:** the warehouse scanners' certificate expired 12 days ago and a Power BI refresh secret 2 days ago; the web shop renews through ACME but ends in 5 days; the VPN and the B2B portal end in 9 and 12 days; the payroll connector's secret ends in 6 days and Salesforce's SAML signing certificate in 11. The HR portal's old secret ends next week too, but its replacement is already in place, so it is left alone.
- **TLS endpoints:** the partner API is missing its intermediate certificate, the ERP answers with the certificate of its old name, the print server still has an RSA 1024 key signed with SHA-1, and one wildcard certificate is on six public sites, all ending the same day.
- **Entra ID apps:** two client secrets are valid for ten years, and three apps with credentials have no owner.
- **Internal PKI:** the issuing CA's certificate ends on 30 April 2027, and seven web server certificates renewed by hand end in the next 45 days, with one RADIUS and one code-signing certificate.
- **Ownership and the calendar:** five TLS certificates have no owner, and seven manual renewals fall in the week of 11 January.

The result: **RED**; 20 of 51 certificates and credentials (39.2 %) with no finding, 22 points down on the last review;
9 red and 23 amber findings and 6 decisions.

## Use it with your own data

1. Export (all read-only):
   ```bash
   python scripts/scan_tls.py hosts.txt --out data              # the endpoints; key size and signature need openssl
   export GRAPH_TOKEN=...                                       # Application.Read.All
   python scripts/export_entra_credentials.py --out data
   ```
   ```powershell
   .\scripts\export_adcs.ps1 -Config "ca01\Example Issuing CA 01" -AutoTemplates Workstation,User -Out data
   ```
2. Add an `owners.csv` and adjust `data/settings.json`, then build the outputs:
   ```bash
   python -m certexpiry review data/
   ```

The scanner only opens a TLS connection and reads the handshake. The exporters use documented Graph and `certutil`
output, but they have not been run against every setup (load balancers that present different certificates, SNI-only
hosts, CAs with custom templates): check the output against your own estate before relying on it.
[docs/review-runbook.md](docs/review-runbook.md) has the monthly cycle and how to renew each kind safely.

The exports contain host, app and certificate names. Keep them inside your organisation:

- real files at the top level (`tls*.csv`, `appcreds*.csv`, `pki*.csv`, `owners*.csv`, `hosts*.txt`, `settings.json`, `data/`) and the `output/` folder are excluded from Git by `.gitignore`;
- only the fictional files in `sample_data/` are committed;
- the Graph token is read from the environment, never written to a file, and secret values are never exported (Graph does not return them).

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

GitHub Actions runs them on Python 3.10 and 3.12 on every push, checks that the committed sample data is what the simulator writes, and keeps the demo report and a screenshot as build artifacts.

13 tests: wildcard names, credential kinds and date formats; a healthy estate with no findings; expired and expiring certificates; automatic renewals; chains, names and weak keys; a wildcard on many hosts as one renewal; app secrets, SAML and rotated credentials; the CA and templates renewed by hand; owners and the calendar; the score, the status and the decisions; other column names and missing files; the demo end to end; and a deterministic demo.

## Next steps

- Run it every month, every two weeks in December, and keep the score as `previous_score`.
- Send each owner their part of `actions.csv` a month before the end date.
- Read certificates from Azure Key Vault and the load balancers next to the scan.
- Open a change for each red finding.

## Background

Built from my work on identity and certificates:

- NDES and Cloud PKI for device certificates through Intune;
- SAML single sign-on and app registrations in Entra ID.

Written from scratch with fictional data; no employer data, systems or exports are used.

## Customisation and contact

Want this adapted to your environment? For example:

- your own hosts, owners and limits;
- Key Vault, load balancers or another CA;
- reminders to each owner from the actions;
- the pack in your team's wiki or ticketing tool.

Get in touch:

- Website (contact form): [inigogonzalezgarcia.github.io](https://inigogonzalezgarcia.github.io/about.html#contacto)
- LinkedIn: [linkedin.com/in/igonzalez93](https://www.linkedin.com/in/igonzalez93)

## License

MIT
