#!/usr/bin/env python3
"""Read-only export from Microsoft Graph for certexpiry: appcreds.csv with every Entra ID application's client secrets
and certificates (with its owners) and the SAML signing certificates of the enterprise apps. GET requests only,
standard library only.

    export GRAPH_TOKEN=...      # an access token for Microsoft Graph with Application.Read.All
    python scripts/export_entra_credentials.py --out data

The token is read from the environment and never written anywhere. Secret values are never returned by Graph; only
their names and dates are exported. Check the output against your own tenant before relying on it."""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path

GRAPH = "https://graph.microsoft.com/v1.0"


def get_all(url: str, token: str) -> list:
    out = []
    while url:
        req = urllib.request.Request(url, method="GET", headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            page = json.loads(r.read().decode("utf-8"))
        out += page.get("value", [])
        url = page.get("@odata.nextLink")
    return out


def q(path: str, **params) -> str:
    return GRAPH + path + ("?" + urllib.parse.urlencode(params, safe="$,()=") if params else "")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", type=Path, default=Path("data"))
    a = p.parse_args()
    token = os.environ.get("GRAPH_TOKEN")
    if not token:
        print("error: set GRAPH_TOKEN to a Microsoft Graph access token", file=sys.stderr)
        return 2
    rows = []
    for app in get_all(q("/applications", **{"$select": "id,displayName,appId,passwordCredentials,keyCredentials", "$expand": "owners($select=displayName)"}), token):
        owners = ";".join(o.get("displayName") or "" for o in app.get("owners") or [])
        for c in app.get("passwordCredentials") or []:
            rows.append([app["displayName"], app["appId"], "Secret", c.get("displayName") or c.get("hint") or "", (c.get("startDateTime") or "")[:19],
                         (c.get("endDateTime") or "")[:19], owners])
        for c in app.get("keyCredentials") or []:
            rows.append([app["displayName"], app["appId"], "Certificate", c.get("displayName") or "", (c.get("startDateTime") or "")[:19],
                         (c.get("endDateTime") or "")[:19], owners])
    for sp in get_all(q("/servicePrincipals", **{"$select": "displayName,appId,preferredSingleSignOnMode,keyCredentials"}), token):
        if (sp.get("preferredSingleSignOnMode") or "").lower() != "saml":
            continue
        for c in sp.get("keyCredentials") or []:
            if (c.get("usage") or "").lower() == "sign":
                rows.append([sp["displayName"], sp["appId"], "SAML signing", c.get("displayName") or "", (c.get("startDateTime") or "")[:19],
                             (c.get("endDateTime") or "")[:19], ""])
    a.out.mkdir(parents=True, exist_ok=True)
    with (a.out / "appcreds.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["App", "AppId", "Kind", "Name", "Start", "End", "Owners"])
        w.writerows(rows)
    print(f"{a.out / 'appcreds.csv'}: {len(rows)} rows")
    print("The SAML rows have no owners: add them in owners.csv, or the app's owners from its application object, if they differ.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
