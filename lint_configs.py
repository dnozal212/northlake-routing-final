"""Lint the Cisco IOS-style configs in the configs folder.

Rules
  1  CUSTOMER-SINGLE interface has strict uRPF (reachable-via rx).
  2  CUSTOMER-MULTI interface has an inbound access-group. Loose uRPF alone
     does not count, and strict uRPF is not allowed there.
  3  No telnet (or "all") in transport input, and no ip http server.
  4  Every line vty section has an access-class ... in.
  5  Every customer BGP neighbor has an inbound prefix-list that exists and
     does not permit 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 0.0.0.0/0.

The config is split into sections: a line with no leading space starts a
section, and the indented lines under it belong to it. Each rule only looks
at the lines inside the section it is checking, so a setting on one
interface can never satisfy the rule for another.

Prints "file:line  rule N: message" for each failure and exits with code 1
if there were any.
"""

import ipaddress
import re
import sys
from pathlib import Path

CONFIG_DIR = Path(__file__).parent / "configs"

# Documentation and benchmarking ranges are deliberately NOT listed here.
BOGONS = [ipaddress.ip_network(p) for p in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
DEFAULT_ROUTE = ipaddress.ip_network("0.0.0.0/0")

PREFIX_LIST_RE = re.compile(
    r"^ip prefix-list (\S+) (?:seq \d+ )?(permit|deny) (\S+)(?: ge (\d+))?(?: le (\d+))?\s*$")


def parse_sections(lines):
    """Group config lines into sections of (line number, text) pairs."""
    sections = []
    current = None
    for number, raw in enumerate(lines, start=1):
        text = raw.rstrip()
        stripped = text.strip()
        if not stripped:
            continue
        if not text[0].isspace():
            if stripped.startswith("!") or stripped == "end":
                current = None          # a top-level "!" closes the section
                continue
            current = {"line": number, "header": stripped, "body": []}
            sections.append(current)
        elif current is not None and not stripped.startswith("!"):
            current["body"].append((number, stripped))
    return sections


def find(section, pattern):
    """First (line number, match) in a section's body, or None."""
    for number, text in section["body"]:
        match = re.search(pattern, text)
        if match:
            return number, match
    return None


def length_range(prefix, ge, le):
    """The prefix lengths a prefix-list entry matches, following IOS rules."""
    low = int(ge) if ge else prefix.prefixlen
    high = int(le) if le else (32 if ge else prefix.prefixlen)
    return low, high


def bogons_permitted(prefix, low, high):
    """Which forbidden ranges a single permit entry could let through."""
    hits = []
    if prefix.prefixlen == 0 and low == 0:
        hits.append(str(DEFAULT_ROUTE))
    for bogon in BOGONS:
        if prefix.subnet_of(bogon):
            hits.append(str(bogon))                 # everything it matches is bogon
        elif bogon.subnet_of(prefix) and high >= bogon.prefixlen:
            hits.append(str(bogon))                 # reaches down into the bogon
    return hits


def check_interface(section, fail):
    description = find(section, r"^description (.*)")
    if not description:
        return
    desc = description[1].group(1)
    strict = find(section, r"^ip verify unicast source reachable-via rx\b")
    loose = find(section, r"^ip verify unicast source reachable-via any\b")
    acl_in = find(section, r"^ip access-group \S+ in\b")
    name = section["header"]

    if re.search(r"\bCUSTOMER-SINGLE\b", desc) and not strict:
        extra = " (only loose uRPF configured)" if loose else ""
        fail(section["line"], 1, f"{name} is CUSTOMER-SINGLE but has no strict uRPF{extra}")

    if re.search(r"\bCUSTOMER-MULTI\b", desc):
        if not acl_in:
            extra = " (loose uRPF alone does not count)" if loose else ""
            fail(section["line"], 2, f"{name} is CUSTOMER-MULTI but has no inbound access-group{extra}")
        if strict:
            fail(strict[0], 2, f"{name} is CUSTOMER-MULTI and must not use strict uRPF")


def check_line(section, fail):
    for number, text in section["body"]:
        match = re.match(r"^transport input (.*)", text)
        if match and set(match.group(1).split()) & {"telnet", "all"}:
            fail(number, 3, f"{section['header']}: '{text}' allows telnet")

    if section["header"].startswith("line vty") and not find(section, r"^access-class \S+ in\b"):
        fail(section["line"], 4, f"{section['header']} has no access-class restricting management access")


def check_bgp(section, prefix_lists, fail):
    customers, inbound = {}, {}
    for number, text in section["body"]:
        match = re.match(r"^neighbor (\S+) description .*\bCUSTOMER-(SINGLE|MULTI)\b", text)
        if match:
            customers[match.group(1)] = number
        match = re.match(r"^neighbor (\S+) prefix-list (\S+) in\b", text)
        if match:
            inbound[match.group(1)] = (number, match.group(2))

    for neighbor, number in customers.items():
        if neighbor not in inbound:
            fail(number, 5, f"customer neighbor {neighbor} has no inbound prefix-list")
            continue
        applied_at, name = inbound[neighbor]
        entries = prefix_lists.get(name)
        if not entries:
            fail(applied_at, 5, f"neighbor {neighbor} uses prefix-list {name}, which is not defined")
            continue
        for entry_line, action, prefix, low, high in entries:
            if action != "permit":
                continue
            hits = bogons_permitted(prefix, low, high)
            if hits:
                fail(entry_line, 5, f"prefix-list {name} (neighbor {neighbor}) permits "
                                    f"{', '.join(hits)}")


def lint_file(path):
    failures = []

    def fail(line, rule, message):
        failures.append((line, rule, message))

    sections = parse_sections(path.read_text().splitlines())

    prefix_lists = {}
    for s in sections:
        match = PREFIX_LIST_RE.match(s["header"])
        if match:
            name, action, prefix, ge, le = match.groups()
            prefix = ipaddress.ip_network(prefix, strict=False)
            low, high = length_range(prefix, ge, le)
            prefix_lists.setdefault(name, []).append((s["line"], action, prefix, low, high))

    has_vty = False
    for s in sections:
        header = s["header"]
        if header.startswith("interface "):
            check_interface(s, fail)
        elif header.startswith("line "):
            has_vty = has_vty or header.startswith("line vty")
            check_line(s, fail)
        elif re.match(r"^ip http server\b", header):
            fail(s["line"], 3, "ip http server is enabled")
        elif header.startswith("router bgp "):
            check_bgp(s, prefix_lists, fail)

    if not has_vty:
        fail(1, 4, "no line vty section, so management access is not restricted")
    return sorted(failures)


def main():
    files = sorted(CONFIG_DIR.glob("*.cfg"))
    if not files:
        print(f"No .cfg files found in {CONFIG_DIR}")
        sys.exit(2)

    total = 0
    for path in files:
        for line, rule, message in lint_file(path):
            print(f"{path.name}:{line}  rule {rule}: {message}")
            total += 1

    print(f"\n{total} failure(s) in {len(files)} file(s)")
    sys.exit(1 if total else 0)


if __name__ == "__main__":
    main()
