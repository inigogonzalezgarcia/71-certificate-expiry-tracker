"""The fictional demo: Northwind Traders, a food wholesaler with offices in Madrid and Bilbao and two warehouses,
reviewing its certificates on Friday 4 December 2026: the TLS certificates found on 34 endpoints, the secrets,
certificates and SAML signing certificates of its Entra ID apps, and its internal PKI (an offline root and one issuing
CA). Every company, host, name and figure is made up; the problems are placed on purpose. The output is deterministic:
the same files every run."""
from __future__ import annotations

import csv
import hashlib
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

REVIEW = datetime(2026, 12, 4, 9, 0)
PUB = "northwind.example"
CORP = "corp.northwind.example"

SETTINGS = {
    "organisation": "Northwind Traders",
    "review": REVIEW.strftime("%Y-%m-%d %H:%M:%S"),
    "red_days": 14,
    "amber_days": 45,
    "auto_red_days": 7,
    "ca_red_days": 180,
    "ca_amber_days": 365,
    "secret_max_days": 730,
    "min_rsa_bits": 2048,
    "min_ec_bits": 256,
    "wildcard_hosts": 5,
    "stampede": 5,
    "horizon_days": 90,
    "score_amber": 90,
    "score_red": 75,
    "previous_score": 61.2,
    "owners": {"pki": "Iker Etxeberria (PKI)", "identity": "Marta Gil (Identity)", "services": "Service owners"},
}

D = lambda days, h=9: REVIEW + timedelta(days=days, hours=h - 9)  # noqa: E731
LE = "R11 (Let's Encrypt)"
DC = "DigiCert Global G2 TLS RSA SHA256 2020 CA1"
INT = "Northwind Issuing CA 01"
WILD = f"*.{PUB}"
# host, port, service, owner, subject, SANs, issuer, days left, life days, key, bits, signature, chain ok, auto, public
TLS = [
    (f"www.{PUB}", 443, "Public website", "Web team", f"www.{PUB}", f"www.{PUB};{PUB}", LE, 52, 90, "EC", 256, "ecdsa-with-SHA384", True, True, True),
    (f"shop.{PUB}", 443, "Web shop", "Web team", f"shop.{PUB}", f"shop.{PUB}", LE, 5, 90, "EC", 256, "ecdsa-with-SHA384", True, True, True),
    (f"api.{PUB}", 443, "Customer API", "Integration team", f"api.{PUB}", f"api.{PUB}", LE, 61, 90, "EC", 256, "ecdsa-with-SHA384", True, True, True),
    (f"api-partners.{PUB}", 443, "Partner API", "Integration team", f"api-partners.{PUB}", f"api-partners.{PUB}", DC, 212, 397, "RSA", 2048, "sha256WithRSAEncryption", False, False, True),
    (f"vpn.{PUB}", 443, "Remote access VPN", "Network team", f"vpn.{PUB}", f"vpn.{PUB}", DC, 9, 397, "RSA", 2048, "sha256WithRSAEncryption", True, False, True),
    (f"b2b.{PUB}", 443, "B2B ordering portal", "Sales systems", f"b2b.{PUB}", f"b2b.{PUB}", DC, 12, 397, "RSA", 2048, "sha256WithRSAEncryption", True, False, True),
    (f"edi.{PUB}", 443, "EDI gateway (AS2)", "Integration team", f"edi.{PUB}", f"edi.{PUB}", DC, 38, 397, "RSA", 2048, "sha256WithRSAEncryption", True, False, True),
    (f"autodiscover.{PUB}", 443, "Mail", "Messaging", f"autodiscover.{PUB}", f"autodiscover.{PUB}", DC, 140, 397, "RSA", 2048, "sha256WithRSAEncryption", True, False, True),
    (f"careers.{PUB}", 443, "Careers site", "", WILD, WILD, DC, 41, 397, "RSA", 2048, "sha256WithRSAEncryption", True, False, True),
    (f"suppliers.{PUB}", 443, "Supplier portal", "Purchasing systems", WILD, WILD, DC, 41, 397, "RSA", 2048, "sha256WithRSAEncryption", True, False, True),
    (f"tracking.{PUB}", 443, "Delivery tracking", "Logistics systems", WILD, WILD, DC, 41, 397, "RSA", 2048, "sha256WithRSAEncryption", True, False, True),
    (f"status.{PUB}", 443, "Status page", "", WILD, WILD, DC, 41, 397, "RSA", 2048, "sha256WithRSAEncryption", True, False, True),
    (f"files.{PUB}", 443, "File transfer", "Integration team", WILD, WILD, DC, 41, 397, "RSA", 2048, "sha256WithRSAEncryption", True, False, True),
    (f"events.{PUB}", 443, "Events microsite", "", WILD, WILD, DC, 41, 397, "RSA", 2048, "sha256WithRSAEncryption", True, False, True),
    (f"intranet.{CORP}", 443, "Intranet", "Workplace team", f"intranet.{CORP}", f"intranet.{CORP}", INT, 410, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"erp.{CORP}", 443, "ERP", "ERP team", f"erp-old.{CORP}", f"erp-old.{CORP}", INT, 260, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"erp-test.{CORP}", 443, "ERP (test)", "ERP team", f"erp-test.{CORP}", f"erp-test.{CORP}", INT, 39, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"wms.{CORP}", 443, "Warehouse management", "Logistics systems", f"wms.{CORP}", f"wms.{CORP}", INT, 220, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"wms-scanner.{CORP}", 8443, "Warehouse scanners", "Logistics systems", f"wms-scanner.{CORP}", f"wms-scanner.{CORP}", INT, -12, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"reports.{CORP}", 443, "Reporting Services", "BI team", f"reports.{CORP}", f"reports.{CORP}", INT, 40, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"grafana.{CORP}", 443, "Monitoring", "IT operations", f"grafana.{CORP}", f"grafana.{CORP}", INT, 37, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"jira.{CORP}", 443, "Jira", "IT operations", f"jira.{CORP}", f"jira.{CORP}", INT, 300, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"print.{CORP}", 443, "Print server", "", f"print.{CORP}", f"print.{CORP}", INT, 520, 1825, "RSA", 1024, "sha1WithRSAEncryption", True, False, False),
    (f"nvr-bilbao.{CORP}", 443, "CCTV recorder Bilbao", "", f"nvr-bilbao.{CORP}", f"nvr-bilbao.{CORP}", "nvr-bilbao (self-signed)", 1300, 3650, "RSA", 2048, "sha1WithRSAEncryption", False, False, False),
    (f"adfs.{CORP}", 443, "AD FS (legacy apps)", "Identity", f"adfs.{CORP}", f"adfs.{CORP}", DC, 36, 397, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"sql-ag.{CORP}", 1433, "SQL availability group", "DBA team", f"sql-ag.{CORP}", f"sql-ag.{CORP}", INT, 190, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"vcenter.{CORP}", 443, "vCenter", "Infrastructure", f"vcenter.{CORP}", f"vcenter.{CORP}", INT, 330, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"backup.{CORP}", 443, "Backup console", "Infrastructure", f"backup.{CORP}", f"backup.{CORP}", INT, 42, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"pos-sync.{CORP}", 443, "Cash-and-carry tills sync", "Retail systems", f"pos-sync.{CORP}", f"pos-sync.{CORP}", INT, 150, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"ndes.{CORP}", 443, "NDES (Intune SCEP)", "Iker Etxeberria (PKI)", f"ndes.{CORP}", f"ndes.{CORP}", INT, 95, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"radius.{CORP}", 443, "Wi-Fi RADIUS (NPS)", "Network team", f"radius.{CORP}", f"radius.{CORP}", INT, 44, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"hr-portal.{CORP}", 443, "HR portal", "HR systems", f"hr-portal.{CORP}", f"hr-portal.{CORP}", INT, 260, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"crm.{CORP}", 443, "CRM", "Sales systems", f"crm.{CORP}", f"crm.{CORP}", INT, 610, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
    (f"kiosk.{CORP}", 443, "Warehouse kiosks", "", f"kiosk.{CORP}", f"kiosk.{CORP}", INT, 380, 730, "RSA", 2048, "sha256WithRSAEncryption", True, False, False),
]
# app, kind, name, days left, life days, owners
APPS = [
    ("Payroll connector", "Password", "prod", 6, 365, "Marta Gil"),
    ("Power BI dataset refresh", "Password", "refresh", -2, 365, ""),
    ("Salesforce", "SAML signing", "", 11, 1095, "Sales systems"),
    ("Expense management", "SAML signing", "", 20, 1095, "Finance systems"),
    ("Concur travel", "SAML signing", "", 400, 1095, "Finance systems"),
    ("HR portal", "Password", "2025", 5, 365, "HR systems"),
    ("HR portal", "Password", "2026", 350, 365, "HR systems"),
    ("Backup reporting", "Password", "never-expires", 2900, 3650, ""),
    ("Warehouse robots API", "Password", "vendor", 1500, 3650, "Logistics systems"),
    ("EDI mapping service", "Certificate", "AS2 client", 38, 730, "Integration team"),
    ("Intune NDES connector", "Certificate", "", 240, 730, "Iker Etxeberria (PKI)"),
    ("Graph inventory script", "Certificate", "", 120, 365, ""),
    ("ServiceDesk mail ingest", "Password", "", 70, 730, "IT operations"),
    ("Jira SSO", "SAML signing", "", 600, 1095, "IT operations"),
    ("Logistics BI", "Password", "", 29, 730, "BI team"),
]
TEMPLATES = [("WebServer", False, 9), ("Workstation", True, 30), ("NDES-Intune", True, 20), ("RADIUS-NPS", False, 2), ("CodeSigning", False, 1)]


def _t(x: datetime) -> str:
    return x.strftime("%Y-%m-%d %H:%M:%S")


def _csv(path: Path, header: list[str], rows: list) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows([["true" if x is True else "false" if x is False else x for x in r] for r in rows])


def write(folder: Path) -> Path:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(71)
    tls = []
    for host, port, svc, owner, subj, sans, issuer, left, life, alg, bits, sig, ok, auto, public in TLS:
        end = D(left, 12).replace(minute=0)
        tp = hashlib.sha1((subj + issuer + str(life) + (WILD if subj == WILD else host)).encode()).hexdigest().upper()
        tls.append([host, port, svc, owner, subj, sans, issuer, _t(end - timedelta(days=life)), _t(end), alg, bits, sig, ok, tp, auto, public])
    apps = []
    for app, kind, name, left, life, owners in APPS:
        end = D(left, 10)
        apps.append([app, "0000" + hashlib.md5(app.encode()).hexdigest()[:4] + "-demo", kind, name, _t(end - timedelta(days=life)), _t(end), owners])
    pki = [["Northwind Root CA", "CA", "", "Northwind Root CA", "2019-03-11 10:00:00", "2034-03-11 10:00:00", "Issued", "false"],
           [INT, "CA", "", INT, "2022-04-30 10:00:00", "2027-04-30 10:00:00", "Issued", "false"]]
    for tpl, auto, n in TEMPLATES:
        for i in range(n):
            left = rnd.randint(3, 44) if not auto and tpl == "WebServer" and i < 6 else rnd.randint(-60, 500)
            if tpl == "RADIUS-NPS":
                left = 44 if i == 0 else 300
            if tpl == "CodeSigning":
                left = 31
            end = D(left, 11)
            subj = {"WebServer": f"web{i:02d}.{CORP}", "Workstation": f"NW-LT-{4100 + i}", "NDES-Intune": f"device-{9000 + i}", "RADIUS-NPS": f"radius{i + 1}.{CORP}",
                    "CodeSigning": "Northwind IT scripts"}[tpl]
            pki.append([INT, "Issued", tpl, subj, _t(end - timedelta(days=730 if tpl != "Workstation" else 365)), _t(end), "Revoked" if (tpl == "Workstation" and i % 9 == 0) else "Issued",
                        "true" if auto else "false"])
    owners = [["kiosk", "Warehouse kiosks", "Logistics systems"]]
    _csv(folder / "tls.csv", ["Host", "Port", "Service", "Owner", "Subject", "SANs", "Issuer", "NotBefore", "NotAfter", "KeyAlgorithm", "KeyBits", "SignatureAlgorithm",
                              "ChainValid", "Thumbprint", "AutoRenew", "Public"], tls)
    _csv(folder / "appcreds.csv", ["App", "AppId", "Kind", "Name", "Start", "End", "Owners"], apps)
    _csv(folder / "pki.csv", ["CA", "Kind", "Template", "Subject", "NotBefore", "NotAfter", "Status", "AutoEnroll"], pki)
    _csv(folder / "owners.csv", ["Match", "Service", "Owner"], owners)
    (folder / "settings.json").write_text(json.dumps(SETTINGS, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return folder
