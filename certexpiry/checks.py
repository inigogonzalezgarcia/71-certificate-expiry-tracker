"""The review. First expiry: certificates, app secrets and SAML signing certificates already expired or ending soon,
automatic renewals that have not happened, and an app credential that already has its replacement is left alone. Then
the TLS endpoints: broken chains, names the certificate does not cover, weak keys and SHA-1, and one wildcard
certificate copied to many hosts. Then Entra ID: secrets that live for years and apps nobody owns. Then the internal PKI:
CA certificates near their end and templates still renewed by hand. Then the calendar: weeks with too many manual
renewals at once. Each finding has a severity, an owner and a due date; a score; decisions."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta

from .model import Data, Item, covers

AREAS = {"expiry": "Expiry", "tls": "TLS endpoints", "entra": "Entra ID apps", "pki": "Internal PKI", "calendar": "Ownership and the calendar"}
SEV = {"RED": 0, "AMBER": 1}
TRACKED = ("TLS", "Secret", "Certificate", "SAML", "CA")
LABEL = {"TLS": "TLS certificate", "Secret": "client secret", "Certificate": "app certificate", "SAML": "SAML signing certificate", "CA": "CA certificate"}


@dataclass
class Finding:
    code: str
    severity: str
    area: str
    subject: str
    text: str
    owner: str = ""
    due: datetime | None = None
    action: str = ""


@dataclass
class Review:
    findings: list[Finding] = field(default_factory=list)
    items: list[dict] = field(default_factory=list)
    calendar: list[dict] = field(default_factory=list)
    decisions: list[dict] = field(default_factory=list)
    score: float = 0.0
    status: str = "GREEN"
    in_scope: int = 0


def pl(n: float, word: str, plural: str | None = None) -> str:
    return f"{n:g} {word if n == 1 else plural or word + 's'}"


def _list(xs, n: int = 6) -> str:
    xs = list(xs)
    return ", ".join(xs[:n]) + (f" and {len(xs) - n} more" if len(xs) > n else "")


def days_left(it: Item, now: datetime) -> int | None:
    return None if it.not_after is None else (it.not_after - now).days


def when(n: int) -> str:
    if n < 0:
        return f"expired {pl(-n, 'day')} ago"
    if n == 0:
        return "expires today"
    return f"expires in {pl(n, 'day')}"


def review(d: Data) -> Review:
    s, own = d.settings, d.settings.owners
    rv = Review()
    now = s.review
    today = now.date()
    tracked = [i for i in d.items if i.kind in TRACKED]
    rv.in_scope = len(tracked)
    bad = defaultdict(set)

    def add(f: Finding, items=()):
        f.due = f.due or datetime.combine(today + timedelta(days=6 if f.severity == "RED" else 24), time(17, 0))
        rv.findings.append(f)
        for it in items:
            bad[id(it)].add(f.code)

    def who(it: Item) -> str:
        if it.owner:
            return it.owner
        return own["identity"] if it.kind in ("Secret", "Certificate", "SAML") else own["pki"] if it.kind in ("CA", "Issued") else own["services"]

    # an app credential with a newer one of the same kind that outlives the warning window is already rotated
    newest = defaultdict(lambda: None)
    for it in tracked:
        if it.app and it.not_after and (newest[(it.app, it.kind)] is None or it.not_after > newest[(it.app, it.kind)]):
            newest[(it.app, it.kind)] = it.not_after

    def rotated(it: Item) -> bool:
        if not it.app:
            return False
        n = newest[(it.app, it.kind)]
        return n is not None and n > it.not_after and (n - now).days > s.amber_days

    # --- expiry: one finding per certificate, so a certificate installed on several endpoints is one renewal
    shared = defaultdict(list)
    for it in tracked:
        if it.kind == "TLS" and it.thumbprint:
            shared[it.thumbprint].append(it)
    seen = set()
    for it in tracked:
        if it.kind == "CA" or id(it) in seen:
            continue
        group = shared.get(it.thumbprint, [it]) if it.kind == "TLS" and it.thumbprint else [it]
        seen.update(id(x) for x in group)
        n = days_left(it, now)
        if n is None or rotated(it):
            continue
        what = LABEL[it.kind]
        svc = f" ({it.service})" if it.service and it.service not in it.name and len(group) == 1 else ""
        if len(group) > 1:
            svc = f" installed on {pl(len(group), 'endpoint')} ({_list((x.host for x in group), 4)})"
            it = Item(**{**it.__dict__, "name": next((x for x in it.sans + [it.subject] if x.startswith('*.')), it.subject or it.name), "owner": it.owner})
        if n < 0:
            add(Finding("EXPIRED", "RED", "expiry", it.name, f"The {what}{svc} {when(n)}, on {it.not_after:%d %b %Y}" + (": the renewal runs automatically and did not" if it.auto else ""),
                        who(it), datetime.combine(today, time(17, 0)), "Renew it today and check what stopped working since it expired"), group)
        elif it.auto:
            if n <= s.auto_red_days:
                add(Finding("EXPIRING", "RED", "expiry", it.name, f"The {what}{svc} renews automatically but still {when(n)}, on {it.not_after:%d %b %Y}: the renewal is failing",
                            who(it), datetime.combine(today + timedelta(days=1), time(17, 0)), "Look at the renewal job's log (ACME client or autoenrollment) and renew by hand if needed"), group)
        elif n <= s.red_days:
            add(Finding("EXPIRING", "RED", "expiry", it.name, f"The {what}{svc} {when(n)}, on {it.not_after:%a %d %b %Y}",
                        who(it), datetime.combine(min(today + timedelta(days=max(n - 3, 0)), today + timedelta(days=6)), time(17, 0)),
                        "Renew it now and replace it everywhere it is installed" if it.kind == "TLS" else
                        "Add the new credential, update the application or the identity provider, then remove the old one"), group)
        elif n <= s.amber_days:
            add(Finding("EXPIRING", "AMBER", "expiry", it.name, f"The {what}{svc} {when(n)}, on {it.not_after:%a %d %b %Y}",
                        who(it), datetime.combine(today + timedelta(days=max(n - 10, 1)), time(17, 0)), "Plan the renewal with the service owner and book the change"), group)

    # --- TLS endpoints
    tls = [i for i in tracked if i.kind == "TLS"]
    for it in tls:
        if not it.chain_ok:
            add(Finding("CHAIN-BROKEN", "RED" if it.public else "AMBER", "tls", it.name, "The certificate chain does not validate"
                        + (" from the internet: browsers and API clients refuse the connection or warn" if it.public else ": clients that check it fail or have been told not to check"),
                        who(it), None, "Install the intermediate certificate on the server, or reissue from a CA the clients trust"), [it])
        names = it.sans or ([it.subject] if it.subject else [])
        if names and it.host and not any(covers(n, it.host) for n in names):
            add(Finding("NAME-MISMATCH", "RED" if it.public else "AMBER", "tls", it.name, f"The certificate is for {_list(names, 3)}, which does not cover {it.host}",
                        who(it), None, "Reissue with the host name in the subject alternative names"), [it])
        weak = []
        if it.key_bits and (("RSA" in it.key_alg or not it.key_alg) and it.key_bits < s.min_rsa_bits or ("EC" in it.key_alg and it.key_bits < s.min_ec_bits)):
            weak.append(f"{it.key_alg or 'RSA'} {it.key_bits}-bit key")
        if "sha1" in it.sig_alg.lower().replace("-", ""):
            weak.append("SHA-1 signature")
        if weak:
            txt = " and ".join(weak)
            add(Finding("WEAK-CRYPTO", "AMBER", "tls", it.name, txt[0].upper() + txt[1:] + ": rejected by current browsers and below most security baselines",
                        who(it), None, f"Reissue with RSA {s.min_rsa_bits} or ECDSA P-256 and SHA-256"), [it])
    by_tp = defaultdict(list)
    for it in tls:
        if it.thumbprint and any(n.startswith("*.") for n in it.sans + [it.subject]):
            by_tp[it.thumbprint].append(it)
    for tp, xs in by_tp.items():
        if len(xs) >= s.wildcard_hosts:
            name = next(n for n in xs[0].sans + [xs[0].subject] if n.startswith("*."))
            add(Finding("WILDCARD-SPREAD", "AMBER", "tls", name, f"The same wildcard certificate (and its private key) is installed on {pl(len(xs), 'endpoint')}: "
                        + _list((x.host for x in xs), 8) + ": one leaked key exposes all of them, and every renewal must touch every host",
                        own["pki"], None, "Give each service its own certificate, or terminate TLS for them in one place"), xs)

    # --- Entra ID apps
    long_ = [i for i in tracked if i.kind == "Secret" and i.life_days and i.life_days > s.secret_max_days and (days_left(i, now) or 0) >= 0]
    if long_:
        add(Finding("LONG-LIVED-SECRET", "AMBER", "entra", "Client secrets", f"{pl(len(long_), 'client secret')} valid for more than {s.secret_max_days // 365} years: "
                    + _list(f"{i.app} ({i.life_days // 365} years, to {i.not_after:%b %Y})" for i in long_),
                    own["identity"], None, "Replace them with certificates or managed identities, or with secrets of a year at most, and put the next rotation in the calendar"), long_)
    apps = defaultdict(list)
    for i in tracked:
        if i.app:
            apps[i.app].append(i)
    orphans = sorted(a for a, xs in apps.items() if not any(x.owner for x in xs))
    if orphans:
        add(Finding("NO-OWNER", "AMBER", "entra", "Apps with credentials", f"{pl(len(orphans), 'app')} with secrets or certificates and no owner in Entra ID: " + _list(orphans, 8)
                    + ": nobody is told before they expire", own["identity"], None, "Add at least one owner (a person and a group) to each app"),
            [x for a in orphans for x in apps[a]])

    # --- internal PKI
    for it in (i for i in d.items if i.kind == "CA"):
        n = days_left(it, now)
        if n is None:
            continue
        if n <= s.ca_amber_days:
            sev = "RED" if n <= s.ca_red_days else "AMBER"
            add(Finding("CA-EXPIRING", sev, "pki", it.name, f"The CA certificate {when(n)}, on {it.not_after:%d %b %Y}: certificates it issues cannot outlive it, so new ones are already "
                        "being shortened, and when it ends everything it issued stops being trusted",
                        own["pki"], None, "Renew the CA certificate (with a new key if the old one is over its planned life) and publish it to every trust store and the AIA/CDP locations"), [it])
    manual = defaultdict(list)
    for it in (i for i in d.items if i.kind == "Issued" and not i.revoked and not i.auto):
        n = days_left(it, now)
        if n is not None and 0 <= n <= s.amber_days:
            manual[it.template or "(no template)"].append(it)
    for tpl, xs in sorted(manual.items()):
        add(Finding("TEMPLATE-MANUAL", "AMBER", "pki", tpl, f"{pl(len(xs), 'certificate')} of this template {'expires' if len(xs) == 1 else 'expire'} in the next {s.amber_days} days and {'is' if len(xs) == 1 else 'are'} renewed by hand: "
                    + _list((x.name for x in xs), 5), own["pki"], None, "Turn on autoenrollment for the template (or move it to Cloud PKI with Intune) and renew these ones now"))

    # --- ownership and the calendar
    nobody = [i for i in tls if not i.owner]
    if nobody:
        add(Finding("NO-OWNER", "AMBER", "calendar", "TLS certificates", f"{pl(len(nobody), 'TLS certificate')} with no owner: " + _list((i.name for i in nobody), 8)
                    + ": the renewal reminder goes to nobody", own["services"], None, "Name an owner for each in owners.csv (and in the CMDB), and send the reminders to a group"), nobody)
    upcoming = sorted((i for i in tracked if not i.auto and i.not_after and 0 <= (i.not_after - now).days <= s.horizon_days and not rotated(i)), key=lambda i: i.not_after)
    weeks = defaultdict(list)
    done = set()
    for i in upcoming:
        k = i.thumbprint or id(i)
        if k in done:
            continue
        done.add(k)
        if i.kind == "TLS" and len(shared.get(i.thumbprint, [])) > 1:
            i = Item(**{**i.__dict__, "name": f"{next((x for x in i.sans + [i.subject] if x.startswith('*.')), i.subject)} ({len(shared[i.thumbprint])} endpoints)"})
        monday = (i.not_after - timedelta(days=i.not_after.weekday())).date()
        weeks[monday].append(i)
    rv.calendar = [{"week": f"{w:%Y-%m-%d}", "renewals": len(xs), "items": "; ".join(x.name for x in xs)} for w, xs in sorted(weeks.items())]
    for w, xs in sorted(weeks.items()):
        if len(xs) >= s.stampede:
            add(Finding("RENEWAL-STAMPEDE", "AMBER", "calendar", f"Week of {w:%d %b}", f"{pl(len(xs), 'manual renewal')} fall in the same week: " + _list((x.name for x in xs), 6),
                        own["pki"], None, "Renew some of them early to spread the work, and automate the ones that can be"))

    # --- tables, score and decisions
    for it in tracked:
        n = days_left(it, now)
        rv.items.append({"kind": it.kind, "name": it.name, "service": it.service, "owner": it.owner, "not_after": f"{it.not_after:%Y-%m-%d}" if it.not_after else "",
                         "days_left": "" if n is None else n, "auto": "yes" if it.auto else "", "issuer": it.issuer, "cert": it.thumbprint or it.name,
                         "findings": " ".join(sorted(bad[id(it)]))})
    rv.items.sort(key=lambda x: (not x["findings"], x["days_left"] if x["days_left"] != "" else 99999, x["name"].lower()))
    healthy = [i for i in tracked if not bad[id(i)]]
    rv.score = round(100 * len(healthy) / len(tracked), 1) if tracked else 100.0

    def has(*codes, sev=None):
        return [f for f in rv.findings if f.code in codes and (sev is None or f.severity == sev)]

    def dec(t, detail, owner, due):
        rv.decisions.append({"decision": t, "detail": detail, "owner": owner, "due": due})
    soon = datetime.combine(today + timedelta(days=6), time(17, 0))
    urgent = has("EXPIRED") + has("EXPIRING", sev="RED")
    if urgent:
        dec("Renew what has expired or ends in the next two weeks", _list((f"{f.subject} ({_short(f.text)})" for f in urgent), 8),
            own["services"], datetime.combine(today + timedelta(days=1), time(17, 0)))
    if has("CHAIN-BROKEN", "NAME-MISMATCH"):
        dec("Fix the broken chains and the names the certificates do not cover", _list(dict.fromkeys(f.subject for f in has("CHAIN-BROKEN", "NAME-MISMATCH"))), own["services"], soon)
    if has("CA-EXPIRING"):
        dec("Plan the renewal of the CA certificate", _list(f"{f.subject} ({_short(f.text)})" for f in has("CA-EXPIRING")), own["pki"], soon + timedelta(days=7))
    if has("WEAK-CRYPTO"):
        dec("Reissue the certificates with weak keys or SHA-1", _list(f.subject for f in has("WEAK-CRYPTO")), own["services"], soon + timedelta(days=18))
    if has("LONG-LIVED-SECRET") or has("NO-OWNER") and any(f.area == "entra" for f in has("NO-OWNER")):
        dec("Give every app an owner and short-lived credentials", "; ".join(f.text.split(":")[0] for f in rv.findings if f.area == "entra"), own["identity"], soon + timedelta(days=18))
    if has("TEMPLATE-MANUAL", "RENEWAL-STAMPEDE", "WILDCARD-SPREAD") or has("EXPIRING", sev="AMBER") or any(f.area == "calendar" for f in rv.findings):
        n_amber = len(has("EXPIRING", sev="AMBER"))
        parts = ([f"{pl(n_amber, 'renewal')} in the next {s.amber_days} days"] if n_amber else []) + [f"{f.subject}: {f.text.split(':')[0]}" for f in has("TEMPLATE-MANUAL", "RENEWAL-STAMPEDE", "WILDCARD-SPREAD")]
        if any(f.area == "calendar" and f.code == "NO-OWNER" for f in rv.findings):
            parts.append(next(f.text.split(":")[0] for f in rv.findings if f.area == "calendar" and f.code == "NO-OWNER"))
        dec("Book the coming renewals, automate the manual ones and name the owners", "; ".join(parts), own["pki"], soon + timedelta(days=18))

    red = any(f.severity == "RED" for f in rv.findings)
    amber = any(f.severity == "AMBER" for f in rv.findings)
    rv.status = "RED" if red or rv.score < s.score_red else "AMBER" if amber or rv.score < s.score_amber else "GREEN"
    rv.findings.sort(key=lambda f: (SEV[f.severity], list(AREAS).index(f.area), f.code, f.subject))
    return rv


def _short(text: str) -> str:
    """'The TLS certificate (Portal) expires in 9 days, on …' -> 'expires in 9 days'."""
    for key in ("expired", "expires"):
        i = text.find(key)
        if i >= 0:
            return text[i:].split(",")[0].split(":")[0]
    return text.split(":")[0]


def summary(d: Data, rv: Review) -> dict:
    items = rv.items
    return {"status": rv.status, "score": rv.score, "previous": d.settings.previous_score, "items": rv.in_scope,
            "healthy": sum(1 for x in items if not x["findings"]),
            # certificates, not endpoints: a wildcard on six hosts is one renewal
            "expired": len({x["cert"] for x in items if x["days_left"] != "" and x["days_left"] < 0}),
            "soon": len({x["cert"] for x in items if x["days_left"] != "" and 0 <= x["days_left"] <= d.settings.amber_days}),
            "tls": sum(1 for x in items if x["kind"] == "TLS"), "apps": len({x["service"] for x in items if x["kind"] in ("Secret", "Certificate", "SAML")}),
            "red": sum(1 for f in rv.findings if f.severity == "RED"), "amber": sum(1 for f in rv.findings if f.severity == "AMBER"),
            "decisions": len(rv.decisions)}
