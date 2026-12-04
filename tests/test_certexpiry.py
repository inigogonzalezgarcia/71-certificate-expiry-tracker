import csv
import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from certexpiry import simulate
from certexpiry.checks import review, summary
from certexpiry.cli import OUTPUTS, run
from certexpiry.model import covers, cred_kind, load, parse_dt

NOW = datetime(2026, 12, 4, 9, 0)
TH = ["Host", "Port", "Service", "Owner", "Subject", "SANs", "Issuer", "NotBefore", "NotAfter", "KeyAlgorithm", "KeyBits", "SignatureAlgorithm", "ChainValid",
      "Thumbprint", "AutoRenew", "Public"]
AH = ["App", "AppId", "Kind", "Name", "Start", "End", "Owners"]
PH = ["CA", "Kind", "Template", "Subject", "NotBefore", "NotAfter", "Status", "AutoEnroll"]


def t(days):
    return (NOW + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def tls(host, days=200, owner="Web team", sans=None, chain="true", bits=2048, sig="sha256WithRSAEncryption", auto="false", public="true", tp=None, life=397):
    return [host, 443, "Svc " + host, owner, host, sans if sans is not None else host, "Test CA", t(days - life), t(days), "RSA", bits, sig, chain,
            tp or hashlib.sha1(host.encode()).hexdigest(), auto, public]


def app(name, kind="Password", days=200, life=365, owners="Ana", label=""):
    return [name, "id-" + name, kind, label, t(days - life), t(days), owners]


def write(folder: Path, tls_rows=None, app_rows=None, pki_rows=None, settings=None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    for name, header, rows in (("tls.csv", TH, tls_rows), ("appcreds.csv", AH, app_rows), ("pki.csv", PH, pki_rows)):
        if rows is None:
            continue
        with (folder / name).open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(rows)
    (folder / "settings.json").write_text(json.dumps({"organisation": "Test", "review": NOW.strftime("%Y-%m-%d %H:%M:%S"), **(settings or {})}), encoding="utf-8")
    return folder


def codes(rv):
    return [f.code for f in rv.findings]


def test_model_helpers():
    assert covers("*.example.com", "www.example.com") and not covers("*.example.com", "a.b.example.com") and not covers("*.example.com", "example.com")
    assert covers("WWW.example.com", "www.example.com.")
    assert cred_kind("Password") == "Secret" and cred_kind("AsymmetricX509Cert") == "Certificate" and cred_kind("SAML signing") == "SAML"
    assert parse_dt("Jan 15 12:00:00 2027 GMT").month == 1 and parse_dt("2027-01-15T12:00:00Z").day == 15 and parse_dt("soon") is None


def test_healthy_estate_has_no_findings(tmp_path):
    rv = review(load(write(tmp_path, [tls(f"h{i}.example.com") for i in range(4)], [app("A"), app("B", kind="SAML signing", life=1095)])))
    assert rv.findings == [] and rv.status == "GREEN" and rv.score == 100.0 and rv.decisions == []


def test_expired_and_expiring(tmp_path):
    rows = [tls("old.example.com", days=-3), tls("red.example.com", days=10), tls("amber.example.com", days=30), tls("fine.example.com", days=120)]
    rv = review(load(write(tmp_path, rows)))
    by = {(f.code, f.subject): f for f in rv.findings}
    assert by[("EXPIRED", "old.example.com:443")].severity == "RED" and "expired 3 days ago" in by[("EXPIRED", "old.example.com:443")].text
    assert by[("EXPIRING", "red.example.com:443")].severity == "RED"
    assert by[("EXPIRING", "amber.example.com:443")].severity == "AMBER"
    assert not any(s == "fine.example.com:443" for _, s in by)


def test_automatic_renewals_only_flag_when_they_fail(tmp_path):
    rows = [tls("acme-ok.example.com", days=25, auto="true", life=90), tls("acme-stuck.example.com", days=5, auto="true", life=90)]
    rv = review(load(write(tmp_path, rows)))
    subjects = [f.subject for f in rv.findings]
    assert "acme-ok.example.com:443" not in subjects
    f = next(f for f in rv.findings if f.subject == "acme-stuck.example.com:443")
    assert f.severity == "RED" and "renewal is failing" in f.text


def test_tls_chain_name_and_crypto(tmp_path):
    rows = [tls("api.example.com", chain="false"), tls("erp.corp.example.com", sans="erp-old.corp.example.com", public="false"),
            tls("print.corp.example.com", bits=1024, sig="sha1WithRSAEncryption", public="false"), tls("www.example.com", sans="*.example.com")]
    rv = review(load(write(tmp_path, rows)))
    by = {(f.code, f.subject): f for f in rv.findings}
    assert by[("CHAIN-BROKEN", "api.example.com:443")].severity == "RED"
    assert by[("NAME-MISMATCH", "erp.corp.example.com:443")].severity == "AMBER"
    assert by[("WEAK-CRYPTO", "print.corp.example.com:443")].text.startswith("RSA 1024-bit key and SHA-1 signature")
    assert not any(c == "NAME-MISMATCH" and s == "www.example.com:443" for c, s in by)


def test_wildcard_spread_is_one_renewal(tmp_path):
    rows = [tls(f"s{i}.example.com", days=30, sans="*.example.com", tp="ABC") for i in range(5)]
    rv = review(load(write(tmp_path, rows)))
    assert codes(rv).count("EXPIRING") == 1 and "installed on 5 endpoints" in next(f.text for f in rv.findings if f.code == "EXPIRING")
    assert "WILDCARD-SPREAD" in codes(rv)
    assert rv.calendar[0]["renewals"] == 1 and summary(load(tmp_path), rv)["soon"] == 1


def test_app_credentials(tmp_path):
    rows = [app("Payroll", days=6), app("HR", days=5, label="old"), app("HR", days=350, label="new"), app("Backup", days=2900, life=3650, owners=""),
            app("Sales", kind="SAML signing", days=11, life=1095)]
    rv = review(load(write(tmp_path, app_rows=rows)))
    by = {(f.code, f.subject): f for f in rv.findings}
    assert by[("EXPIRING", "Payroll")].severity == "RED" and by[("EXPIRING", "Sales")].text.startswith("The SAML signing certificate expires in 11 days")
    assert not any(s.startswith("HR") for _, s in by)                       # already rotated
    assert "Backup (10 years" in by[("LONG-LIVED-SECRET", "Client secrets")].text
    assert "Backup" in by[("NO-OWNER", "Apps with credentials")].text


def test_internal_pki(tmp_path):
    pki = [["Root", "CA", "", "Root", "2019-01-01", t(3000), "Issued", "false"], ["Issuing", "CA", "", "Issuing CA", "2022-01-01", t(150), "Issued", "false"]]
    pki += [["Issuing CA", "Issued", "WebServer", f"web{i}", "2025-01-01", t(10 + i), "Issued", "false"] for i in range(3)]
    pki += [["Issuing CA", "Issued", "Workstation", f"pc{i}", "2026-01-01", t(10), "Issued", "true"] for i in range(3)]
    pki += [["Issuing CA", "Issued", "WebServer", "revoked", "2025-01-01", t(12), "Revoked", "false"]]
    rv = review(load(write(tmp_path, [tls("a.example.com")], pki_rows=pki)))
    ca = next(f for f in rv.findings if f.code == "CA-EXPIRING")
    assert ca.subject == "Issuing CA" and ca.severity == "RED"
    tm = [f for f in rv.findings if f.code == "TEMPLATE-MANUAL"]
    assert len(tm) == 1 and tm[0].subject == "WebServer" and tm[0].text.startswith("3 certificates")


def test_owners_and_the_calendar(tmp_path):
    rows = [tls(f"x{i}.example.com", days=40 + i % 3, owner="") for i in range(5)] + [tls("kiosk.example.com", owner="")]
    folder = write(tmp_path, rows, settings={"stampede": 5})
    (folder / "owners.csv").write_text("Match,Service,Owner\nkiosk,Kiosks,Logistics\n", encoding="utf-8")
    d = load(folder)
    assert next(i for i in d.items if i.host == "kiosk.example.com").owner == "Logistics"
    rv = review(d)
    nob = next(f for f in rv.findings if f.code == "NO-OWNER" and f.area == "calendar")
    assert nob.text.startswith("5 TLS certificates") and "kiosk" not in nob.text
    assert any(f.code == "RENEWAL-STAMPEDE" for f in rv.findings)


def test_score_status_and_decisions(tmp_path):
    rows = [tls(f"h{i}.example.com") for i in range(4)] + [tls("soon.example.com", days=30)]
    d = load(write(tmp_path, rows, settings={"previous_score": 70}))
    rv = review(d)
    assert rv.score == 80.0 and rv.status == "AMBER"
    assert [x["decision"] for x in rv.decisions] == ["Book the coming renewals, automate the manual ones and name the owners"]
    sm = summary(d, rv)
    assert sm["items"] == 5 and sm["healthy"] == 4 and sm["amber"] == 1 and sm["red"] == 0


def test_other_column_names_and_missing_files(tmp_path):
    f = tmp_path / "a"
    f.mkdir()
    (f / "tls.csv").write_text("Hostname;ValidTo;DnsNames;Trusted\nmail.example.com;15/01/2027;mail.example.com;yes\n", encoding="utf-8")
    d = load(f)
    assert d.items[0].name == "mail.example.com:443" and d.items[0].not_after.month == 1 and d.items[0].chain_ok
    assert d.sources == {"tls.csv": 1}
    with pytest.raises(FileNotFoundError):
        load(tmp_path / "nothing")


def test_demo_end_to_end(tmp_path):
    simulate.write(tmp_path / "data")
    sm = run(tmp_path / "data", tmp_path / "out")
    for name in OUTPUTS:
        assert (tmp_path / "out" / name).stat().st_size > 0
    assert sm["status"] == "RED" and sm["items"] == 51 and sm["healthy"] == 20 and sm["red"] == 9 and sm["decisions"] == 6
    got = (tmp_path / "out" / "findings.csv").read_text(encoding="utf-8")
    for code in ("EXPIRED", "CHAIN-BROKEN", "NAME-MISMATCH", "WILDCARD-SPREAD", "CA-EXPIRING", "LONG-LIVED-SECRET", "TEMPLATE-MANUAL", "RENEWAL-STAMPEDE"):
        assert code in got
    assert "Decisions" in (tmp_path / "out" / "cert-pack.md").read_text(encoding="utf-8")


def test_demo_is_deterministic(tmp_path):
    def digest(folder):
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(simulate.write(folder).iterdir())}
    assert digest(tmp_path / "a") == digest(tmp_path / "b")
