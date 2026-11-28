"""Route Origin Validation (RFC 6811) for the Northlake Fiber prototype.

Reads roas.csv and announcements.csv, labels every announcement as
Valid, Invalid or NotFound, prints a summary, and explains each Invalid.

Exits with code 1 if any northlake or customer announcement is not Valid,
because those are routes Northlake would be sending to the internet.
"""

import csv
import ipaddress
import sys
from pathlib import Path

DATA_DIR = Path(__file__).parent
STATES = ["Valid", "Invalid", "NotFound"]
SOURCES = ["northlake", "customer", "internet"]
OUR_SOURCES = {"northlake", "customer"}


def load_roas(path):
    roas = []
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            roas.append({
                "prefix": ipaddress.ip_network(row["prefix"]),
                "max_length": int(row["max_length"]),
                "origin_as": int(row["origin_as"]),
            })
    return roas


def load_announcements(path):
    announcements = []
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            announcements.append({
                "prefix": ipaddress.ip_network(row["prefix"]),
                "origin_as": int(row["origin_as"]),
                "source": row["source"],
            })
    return announcements


def covers(roa, route_prefix):
    """A ROA covers a route if the ROA's prefix contains the route's prefix."""
    return (roa["prefix"].version == route_prefix.version
            and route_prefix.subnet_of(roa["prefix"]))


def mismatch_reason(roa, route):
    """Explain why a covering ROA does not match the route."""
    problems = []
    if route["origin_as"] != roa["origin_as"]:
        problems.append(f"origin AS{route['origin_as']} is not the "
                        f"authorized AS{roa['origin_as']}")
    if route["prefix"].prefixlen > roa["max_length"]:
        problems.append(f"length {route['prefix'].prefixlen} exceeds "
                        f"max length {roa['max_length']}")
    return f"covered by {roa['prefix']} but " + " and ".join(problems)


def validate(route, roas):
    """Return (state, reasons) for one announcement, following RFC 6811."""
    covering = [roa for roa in roas if covers(roa, route["prefix"])]
    if not covering:
        return "NotFound", []

    for roa in covering:
        if (route["origin_as"] == roa["origin_as"]
                and route["prefix"].prefixlen <= roa["max_length"]):
            return "Valid", []

    return "Invalid", [mismatch_reason(roa, route) for roa in covering]


def main():
    roas = load_roas(DATA_DIR / "roas.csv")
    announcements = load_announcements(DATA_DIR / "announcements.csv")

    counts = {source: {state: 0 for state in STATES} for source in SOURCES}
    invalid_routes = []
    our_problems = []

    for route in announcements:
        state, reasons = validate(route, roas)
        counts.setdefault(route["source"], {s: 0 for s in STATES})[state] += 1
        if state == "Invalid":
            invalid_routes.append((route, reasons))
        if route["source"] in OUR_SOURCES and state != "Valid":
            our_problems.append((route, state))

    # Summary table
    print(f"{'source':<10} {'Valid':>7} {'Invalid':>8} {'NotFound':>9} {'Total':>6}")
    print("-" * 44)
    for source, row in counts.items():
        print(f"{source:<10} {row['Valid']:>7} {row['Invalid']:>8} "
              f"{row['NotFound']:>9} {sum(row.values()):>6}")
    print("-" * 44)
    totals = {s: sum(row[s] for row in counts.values()) for s in STATES}
    print(f"{'total':<10} {totals['Valid']:>7} {totals['Invalid']:>8} "
          f"{totals['NotFound']:>9} {sum(totals.values()):>6}")

    # Reasons for every Invalid route (ours first)
    invalid_routes.sort(key=lambda item: (item[0]["source"] not in OUR_SOURCES,
                                          item[0]["prefix"]))
    print(f"\nInvalid routes ({len(invalid_routes)}):")
    for route, reasons in invalid_routes:
        print(f"  [{route['source']}] {route['prefix']} from AS{route['origin_as']}")
        for reason in reasons:
            print(f"      - {reason}")

    if our_problems:
        print(f"\nERROR: {len(our_problems)} Northlake/customer route(s) are not Valid:")
        for route, state in our_problems:
            print(f"  [{route['source']}] {route['prefix']} from "
                  f"AS{route['origin_as']} is {state}")
        sys.exit(1)

    print("\nOK: every Northlake and customer route is Valid.")


if __name__ == "__main__":
    main()
