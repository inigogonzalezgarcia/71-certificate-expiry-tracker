"""Loading: the TLS certificates found on the endpoints (tls.csv), the secrets, certificates and SAML signing
certificates of the Entra ID applications (appcreds.csv), the internal PKI's CA certificates and the certificates it
issued (pki.csv), who owns what (owners.csv) and the review settings (settings.json). Forgiving column names, into one
list of tracked items. At least one of tls.csv and appcreds.csv is required."""
from __future__ import annotations

import csv
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

TLS_ALIASES = {
    "host": ["Host", "Hostname", "Endpoint"],
    "port": ["Port"],
    "service": ["Service", "Application"],
    "owner": ["Owner"],
    "subject": ["Subject", "CommonName", "CN"],
    "sans": ["SANs", "SubjectAltNames", "DnsNames"],
    "issuer": ["Issuer"],
    "not_before": ["NotBefore", "ValidFrom", "Start"],
    "not_after": ["NotAfter", "ValidTo", "Expires", "End"],
    "key_alg": ["KeyAlgorithm", "PublicKeyAlgorithm"],
    "key_bits": ["KeyBits", "KeySize"],
    "sig_alg": ["SignatureAlgorithm", "SigAlg"],
    "chain_ok": ["ChainValid", "ChainOk", "Trusted"],
    "thumbprint": ["Thumbprint", "Fingerprint", "SHA1"],
    "auto": ["AutoRenew", "Automated", "Acme"],
    "public": ["Public", "InternetFacing", "External"],
}
APP_ALIASES = {
    "app": ["App", "Application", "DisplayName"],
    "app_id": ["AppId", "ClientId"],
    "kind": ["Kind", "Type", "CredentialType"],
    "name": ["Name", "Hint", "KeyId", "Description"],
    "start": ["Start", "StartDateTime", "NotBefore"],
    "end": ["End", "EndDateTime", "NotAfter", "Expires"],
    "owners": ["Owners", "Owner"],
}
PKI_ALIASES = {
    "ca": ["CA", "CertificationAuthority", "Authority"],
    "kind": ["Kind", "Type"],
    "template": ["Template", "CertificateTemplate"],
    "subject": ["Subject", "CommonName"],
    "not_before": ["NotBefore", "ValidFrom"],
    "not_after": ["NotAfter", "ValidTo", "Expires"],
    "status": ["Status", "Disposition"],
    "auto": ["AutoEnroll", "Autoenrollment", "AutoRenew"],
}
OWNER_ALIASES = {"match": ["Match", "Pattern", "Host", "App"], "service": ["Service"], "owner": ["Owner"]}
FILES = {"tls.csv": "TLS endpoints", "appcreds.csv": "App credentials", "pki.csv": "PKI certificates", "owners.csv": "Owners"}


def _norm(s) -> str:
    s = unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode().lower()
    return re.sub(r"\s+", " ", s).strip()


def yes(v) -> bool:
    return _norm(v) in {"yes", "y", "true", "1", "x", "on", "auto", "acme", "enabled"}


def parse_dt(v) -> datetime | None:
    s = str(v or "").strip().replace("Z", "")
    if "." in s and ("T" in s or ":" in s):
        s = s.split(".")[0]
    s = re.sub(r"[+-]\d\d:\d\d$", "", s) if "T" in s else s
    s = re.sub(r"\s+GMT$", "", s)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%Y-%m-%d", "%d/%m/%Y",
                "%b %d %H:%M:%S %Y", "%b  %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def cred_kind(v) -> str:
    """'Password', 'secret', 'clientSecret' -> Secret; 'AsymmetricX509Cert', 'certificate' -> Certificate; 'SAML', 'token signing' -> SAML."""
    t = _norm(v)
    if "saml" in t or "sign" in t:
        return "SAML"
    if "pass" in t or "secret" in t:
        return "Secret"
    return "Certificate"


def covers(name: str, host: str) -> bool:
    """A certificate name (exact or *.wildcard of one label) covers a host name."""
    name, host = name.lower().strip().rstrip("."), host.lower().strip().rstrip(".")
    if name == host:
        return True
    if name.startswith("*."):
        rest = name[2:]
        return host.endswith("." + rest) and host.count(".") == rest.count(".") + 1
    return False


@dataclass
class Item:
    kind: str                            # TLS, Secret, Certificate, SAML, CA or Issued
    name: str                            # host:port, app (credential), CA or subject
    not_after: datetime | None
    not_before: datetime | None = None
    service: str = ""
    owner: str = ""
    auto: bool = False
    public: bool = False
    subject: str = ""
    sans: list = field(default_factory=list)
    issuer: str = ""
    key_alg: str = ""
    key_bits: int = 0
    sig_alg: str = ""
    chain_ok: bool = True
    thumbprint: str = ""
    host: str = ""
    app: str = ""
    template: str = ""
    revoked: bool = False

    @property
    def life_days(self) -> int | None:
        return (self.not_after - self.not_before).days if self.not_after and self.not_before else None


@dataclass
class Settings:
    organisation: str = "Your organisation"
    review: datetime = field(default_factory=datetime.now)
    red_days: int = 14                   # expiring within this many days: RED
    amber_days: int = 45                 # ...within this many: AMBER
    auto_red_days: int = 7               # an automatically renewed certificate this close to its end has not renewed: RED
    ca_red_days: int = 180               # a CA certificate this close to its end: RED
    ca_amber_days: int = 365             # ...this close: AMBER
    secret_max_days: int = 730           # app secrets valid longer than this
    min_rsa_bits: int = 2048
    min_ec_bits: int = 256
    wildcard_hosts: int = 5              # one wildcard certificate on this many hosts or more
    stampede: int = 6                    # this many manual renewals in one week
    horizon_days: int = 90               # how far ahead the renewal weeks are looked at
    score_amber: float = 90.0
    score_red: float = 75.0
    previous_score: float | None = None
    owners: dict = field(default_factory=lambda: {"pki": "PKI team", "identity": "Identity team", "services": "Service owners"})


@dataclass
class Data:
    items: list[Item]
    settings: Settings = field(default_factory=Settings)
    sources: dict = field(default_factory=dict)


def _read(path: Path) -> list[dict]:
    raw = path.read_bytes()
    text = raw.decode("utf-16") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8-sig")
    head = text.splitlines()[0] if text else ""
    delim = "," if head.count(",") >= head.count(";") else ";"
    return list(csv.DictReader(text.splitlines(), delimiter=delim))


def _rows(path: Path, aliases: dict) -> list[dict]:
    rows = _read(path)
    fields = list(rows[0].keys()) if rows else []
    lower = {_norm(f): f for f in fields if f}
    pick = {}
    for k, names in aliases.items():
        for n in names:
            if _norm(n) in lower:
                pick[k] = lower[_norm(n)]
                break
    return [{k: str(r.get(col) or "").strip() for k, col in pick.items()} for r in rows]


def _settings(path: Path) -> Settings:
    s = Settings()
    if not path.exists():
        return s
    for k, v in json.loads(path.read_text(encoding="utf-8")).items():
        if k == "review":
            s.review = parse_dt(v) or s.review
        elif k == "owners" and isinstance(v, dict):
            s.owners.update(v)
        elif hasattr(s, k):
            setattr(s, k, v)
    return s


def _int(v) -> int:
    try:
        return int(float(str(v).strip()))
    except ValueError:
        return 0


def load(folder: Path) -> Data:
    folder = Path(folder)
    if not (folder / "tls.csv").exists() and not (folder / "appcreds.csv").exists():
        raise FileNotFoundError(f"neither {folder / 'tls.csv'} nor {folder / 'appcreds.csv'} found: see docs/data-format.md")
    d = Data(items=[], settings=_settings(folder / "settings.json"))
    f = folder / "tls.csv"
    if f.exists():
        for r in _rows(f, TLS_ALIASES):
            if not r.get("host"):
                continue
            port = r.get("port") or "443"
            ck = r.get("chain_ok", "")
            d.items.append(Item("TLS", f"{r['host']}:{port}", parse_dt(r.get("not_after")), parse_dt(r.get("not_before")), r.get("service", ""), r.get("owner", ""),
                                yes(r.get("auto")), yes(r.get("public")), r.get("subject", ""),
                                [x.strip() for x in re.split(r"[;,|]", r.get("sans", "")) if x.strip()], r.get("issuer", ""), r.get("key_alg", "").upper(),
                                _int(r.get("key_bits")), r.get("sig_alg", ""), yes(ck) if ck else True, r.get("thumbprint", "").upper().replace(":", ""), host=r["host"]))
    f = folder / "appcreds.csv"
    if f.exists():
        for r in _rows(f, APP_ALIASES):
            if not r.get("app"):
                continue
            k = cred_kind(r.get("kind"))
            label = f" ({r['name']})" if r.get("name") else ""
            d.items.append(Item(k, f"{r['app']}{label}", parse_dt(r.get("end")), parse_dt(r.get("start")), r["app"], r.get("owners", ""), app=r["app"]))
    f = folder / "pki.csv"
    if f.exists():
        for r in _rows(f, PKI_ALIASES):
            if not (r.get("subject") or r.get("ca")):
                continue
            ca = "ca" in _norm(r.get("kind")) and "issued" not in _norm(r.get("kind"))
            st = _norm(r.get("status"))
            d.items.append(Item("CA" if ca else "Issued", r.get("subject") or r.get("ca"), parse_dt(r.get("not_after")), parse_dt(r.get("not_before")),
                                r.get("ca", ""), "", yes(r.get("auto")), template=r.get("template", ""), revoked="revok" in st))
    f = folder / "owners.csv"
    n_own = 0
    if f.exists():
        rules = [r for r in _rows(f, OWNER_ALIASES) if r.get("match")]
        n_own = len(rules)
        for it in d.items:
            for r in rules:
                m = r["match"].lower()
                if m in it.name.lower() or (it.service and m == it.service.lower()):
                    it.service = it.service or r.get("service", "")
                    it.owner = it.owner or r.get("owner", "")
                    break
    d.sources = {}
    for name, kinds in (("tls.csv", ("TLS",)), ("appcreds.csv", ("Secret", "Certificate", "SAML")), ("pki.csv", ("CA", "Issued"))):
        if (folder / name).exists():
            d.sources[name] = sum(1 for i in d.items if i.kind in kinds)
    if (folder / "owners.csv").exists():
        d.sources["owners.csv"] = n_own
    return d
