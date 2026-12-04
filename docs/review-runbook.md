# Running the certificate expiry review

## Every month (every two weeks in December, when change freezes squeeze the calendar)

1. Scan the endpoints with `scripts/scan_tls.py hosts.txt`, export the app credentials with
   `scripts/export_entra_credentials.py` and the CA with `scripts/export_adcs.ps1`.
2. Keep `owners.csv` current, then run `python -m certexpiry review data --out output` and open `output/report.html`.
3. Start with what has expired and what ends in two weeks: book the change today, not the week it expires.
4. Take `cert-pack.md` to the review with the service owners; each decision gets an owner and a date.
5. Keep the score as `previous_score` for next month.

## Renewing a TLS certificate

Reissue with the same names (and any missing ones), install it on every endpoint that uses it (the report lists them
for a shared certificate), restart what needs it, and check from a client: the new end date, the full chain and the
name. Rescan the next day.

## Renewing an app secret or certificate in Entra ID

Add the new credential first, update the application or the vendor's configuration, check it signs in, and only then
remove the old one. For a client secret, prefer a certificate or a managed identity; if it has to be a secret, a year at
most, with the next rotation in the calendar.

## Renewing a SAML signing certificate

Create the new certificate in the enterprise app, send the new metadata or certificate to the service provider, agree
the moment to make it active, and keep the old one until the provider has switched.

## When an automatic renewal did not happen

For ACME, read the client's log (DNS or HTTP challenge, rate limits, a firewall in front of the challenge). For
autoenrollment, check the template's permissions and the client's event log. Renew by hand first if the end is close.

## When the CA certificate is near its end

Renew it well before certificates start being shortened: plan the new CA certificate (and key, if the old one is past
its planned life), publish it to every trust store, AIA and CDP location, and to Intune for the devices, then let the
issued certificates move over as they renew.

## What to keep as evidence

`cert-pack.md`, `findings.csv` and `actions.csv` for each review, and the change record for each renewal.
