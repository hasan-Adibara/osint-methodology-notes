#!/usr/bin/env python3
# LAB-ONLY: adjudicates an OSINT asset registry you build yourself (fixture in
# the lab). No network calls, no scanning -- this is the verification half of
# recon, the part that decides which collected rows are findings and which are
# history.
#
# What it proves: confidence half-life is computable. Give every row a source
# class, a last-corroborated date, and a linkage verdict, and the script tells
# you what is still a finding, what already decayed, and what fails ownership.
#
# Expected output shape:
#   [decay ] breach-credential  admin@corp.example  corroborated 214d ago
#             half-life 90d  -> EXPIRED (verify or cut)
#   [owner ] gh-repo/acme-devops  NO-LINKAGE -> discard (same-name collision)
#   [summary] 5 rows: 2 live, 2 expired, 1 discarded

import csv
import sys
from datetime import datetime, timezone

# Half-lives in days, by observation class. Order of magnitude differences are
# the point: verification budget follows decay rate, not how interesting a row
# looks. A live-looking cloud key decays faster than a staging host.
HALF_LIVES = {
    "secret-in-repo": 7,        # secret-scanning bots sweep continuously
    "breach-credential": 90,    # rotation + MFA kill the value in months
    "exposed-staging": 270,     # hosts rarely move
    "third-party-trust": 180,   # SPF/SAML refs change on vendor cycles
}

# Linkage classes that legitimately admit an asset into the inventory. Anything
# else is the discard pile -- the deliverable nobody builds and everyone needs.
LINKAGE_OK = {
    "registry", "cert-controlled-domain", "asn-assignment",
    "dns-client-zone", "client-confirmed",
}


def days_since(iso_date):
    dt = datetime.strptime(iso_date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).days


def adjudicate(row):
    """Return (verdict, detail) for one registry row."""
    cls = row["class"]
    corrob_days = days_since(row["last_corroborated"])
    linkage = row["linkage"]

    # Ownership first: no documented linkage means the row is noise no matter
    # how juicy it looks. This is the namespace-collision filter.
    if linkage not in LINKAGE_OK:
        return "DISCARD", "no documented linkage (%s)" % linkage

    half = HALF_LIVES.get(cls)
    if half is None:
        return "REVIEW", "unknown observation class"

    # The decay test: a finding whose half-life elapsed between collection and
    # today is not a finding, it is history.
    if corrob_days > half:
        return "EXPIRED", "corroborated %dd ago, half-life %dd" % (
            corrob_days, half)
    return "LIVE", "corroborated %dd ago, half-life %dd" % (
        corrob_days, half)


def main():
    if len(sys.argv) != 2:
        print("usage: %s registry.csv" % sys.argv[0])
        print("columns: name,class,linkage,last_corroborated,note")
        sys.exit(2)
    counts = {"LIVE": 0, "EXPIRED": 0, "DISCARD": 0, "REVIEW": 0}
    with open(sys.argv[1], newline="", encoding="ascii") as fh:
        for row in csv.DictReader(fh):
            verdict, detail = adjudicate(row)
            counts[verdict] += 1
            print("[%-7s] %-22s %-19s %s"
                  % (verdict, row["class"] + "/" + row["name"],
                     row["last_corroborated"], detail))
    print("[summary] %d rows: %d live, %d expired, %d discarded, %d review"
          % (sum(counts.values()), counts["LIVE"],
             counts["EXPIRED"], counts["DISCARD"], counts["REVIEW"]))
    # The operator's next move is deterministic: expired rows re-verify by
    # decay order (shortest half-life first), discards need a re-check trigger
    # only if their linkage class can change (client confirmation, acquisition).
    expired = [r for r in csv.DictReader(open(sys.argv[1], encoding="ascii"))
               if adjudicate(r)[0] == "EXPIRED"]
    for row in sorted(expired, key=lambda r: HALF_LIVES.get(r["class"], 9999)):
        print("[reverify] %s (shortest half-life first)" % row["name"])


if __name__ == "__main__":
    main()
