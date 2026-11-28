"""Generate synthetic Cisco IOS-style router configs for six Northlake sites.

Reads roas.csv and announcements.csv (from generate_data.py) so each BGP
customer's prefix-list and anti-spoofing ACL use that customer's real
prefixes, then writes one config per site into the configs folder.

Addressing:
  10.x            point-to-point links only (backbone, transit, customer)
  198.18.4.0/24   router loopbacks (inside Northlake's infra ROA)
  198.18.1.0/24   management hosts allowed to reach the vty lines
  customer space  whatever the CSVs say (198.18.64.0/18)

A handful of problems are planted on purpose (see PLANTED below) so a
config checker has something to find. Everything else follows policy:
  CUSTOMER-SINGLE -> strict uRPF
  CUSTOMER-MULTI  -> inbound ACL permitting only the customer's prefixes
  customer BGP    -> inbound prefix-list of the customer's prefixes
"""

import csv
import ipaddress
from collections import defaultdict
from pathlib import Path

PROJECT_DIR = Path(__file__).parent
CONFIG_DIR = PROJECT_DIR / "configs"
NORTHLAKE_AS = 64500

SITES = ["harbor", "mill", "ridge", "lakeside", "station", "pine"]

# site index -> (Northlake address, transit address, transit AS)
TRANSIT = {
    0: ("10.255.0.0", "10.255.0.1", 65510),
    3: ("10.255.0.2", "10.255.0.3", 65520),
}

# Customers connected to another provider as well as Northlake.
MULTI_CUSTOMERS = {65001, 65004, 65006, 65009, 65014, 65017, 65023}

# Planted problems: site name -> what is wrong there.
# All fixed. To re-plant them for testing lint_configs.py, restore these:
#   "mill": "no_urpf",            first CUSTOMER-SINGLE interface has no uRPF
#   "ridge": "no_acl",            CUSTOMER-MULTI ACL exists but is not applied
#   "lakeside": "telnet",         vty lines accept telnet
#   "station": "http_server",     ip http server enabled
#   "pine": "no_prefix_list",     first customer neighbor has no inbound prefix-list
PLANTED = {}

P2P_MASK = "255.255.255.254"      # /31


def hostname(site_index):
    return f"nl-{SITES[site_index]}-rtr1"


def loopback(site_index):
    return f"198.18.4.{site_index + 1}"


def load_customers():
    """Return customers sorted by AS, each with announced prefixes and ROA blocks."""
    announced = defaultdict(list)
    with open(PROJECT_DIR / "announcements.csv", newline="") as f:
        for row in csv.DictReader(f):
            if row["source"] == "customer":
                announced[int(row["origin_as"])].append(ipaddress.ip_network(row["prefix"]))

    roa_blocks = defaultdict(list)
    with open(PROJECT_DIR / "roas.csv", newline="") as f:
        for row in csv.DictReader(f):
            asn = int(row["origin_as"])
            if asn in announced:
                roa_blocks[asn].append(ipaddress.ip_network(row["prefix"]))

    customers = []
    for asn in sorted(announced):
        customers.append({
            "asn": asn,
            "prefixes": sorted(announced[asn]),
            # ACL only needs the outer blocks: a /24 inside a /22 is already covered.
            "blocks": list(ipaddress.collapse_addresses(roa_blocks[asn])),
            "type": "CUSTOMER-MULTI" if asn in MULTI_CUSTOMERS else "CUSTOMER-SINGLE",
        })
    return customers


def render(s, customers):
    site = SITES[s]
    problem = PLANTED.get(site)
    name = hostname(s)
    nxt, prv = (s + 1) % len(SITES), (s - 1) % len(SITES)

    # Give each customer at this site its link addresses (Northlake even, customer odd).
    for k, c in enumerate(customers):
        c["interface"] = f"GigabitEthernet0/1/{k}"
        c["nl_ip"] = f"10.1.{s}.{2 * k}"
        c["peer_ip"] = f"10.1.{s}.{2 * k + 1}"

    first_single = next((c for c in customers if c["type"] == "CUSTOMER-SINGLE"), None)
    first_multi = next((c for c in customers if c["type"] == "CUSTOMER-MULTI"), None)
    no_prefix_list_customer = customers[0] if problem == "no_prefix_list" else None

    out = []
    add = out.append

    add("! Synthetic config for the Northlake Fiber prototype - not a real device")
    add("!")
    add(f"hostname {name}")
    add("!")
    add("service timestamps log datetime msec")
    add("ip ssh version 2")
    add("ip http server" if problem == "http_server" else "no ip http server")
    add("no ip http secure-server")
    add("!")

    # --- Interfaces ---------------------------------------------------------
    add("interface Loopback0")
    add(" description Router ID and iBGP source")
    add(f" ip address {loopback(s)} 255.255.255.255")
    add("!")
    add("interface GigabitEthernet0/0/0")
    add(f" description BACKBONE to {hostname(nxt)}")
    add(f" ip address 10.0.0.{2 * s} {P2P_MASK}")
    add(" no shutdown")
    add("!")
    add("interface GigabitEthernet0/0/1")
    add(f" description BACKBONE to {hostname(prv)}")
    add(f" ip address 10.0.0.{2 * prv + 1} {P2P_MASK}")
    add(" no shutdown")
    add("!")
    if s in TRANSIT:
        nl_ip, _, transit_as = TRANSIT[s]
        add("interface GigabitEthernet0/0/2")
        add(f" description TRANSIT AS{transit_as}")
        add(f" ip address {nl_ip} {P2P_MASK}")
        add(" no shutdown")
        add("!")

    for c in customers:
        add(f"interface {c['interface']}")
        add(f" description {c['type']} AS{c['asn']}")
        add(f" ip address {c['nl_ip']} {P2P_MASK}")
        if c["type"] == "CUSTOMER-SINGLE":
            if not (problem == "no_urpf" and c is first_single):
                add(" ip verify unicast source reachable-via rx")
        else:
            if not (problem == "no_acl" and c is first_multi):
                add(f" ip access-group CUST-AS{c['asn']}-IN in")
        add(" no shutdown")
        add("!")

    # --- Filters ------------------------------------------------------------
    add("ip access-list standard MGMT-ACCESS")
    add(" remark Management hosts only")
    add(" permit 198.18.1.0 0.0.0.255")
    add(" deny   any log")
    add("!")
    for c in customers:
        if c["type"] != "CUSTOMER-MULTI":
            continue
        add(f"ip access-list extended CUST-AS{c['asn']}-IN")
        add(f" remark Anti-spoofing for AS{c['asn']}: its link address and its own prefixes only")
        add(f" permit ip host {c['peer_ip']} any")
        for block in c["blocks"]:
            add(f" permit ip {block.network_address} {block.hostmask} any")
        add(" deny   ip any any log")
        add("!")

    for c in customers:
        for seq, prefix in enumerate(c["prefixes"], start=1):
            add(f"ip prefix-list CUST-AS{c['asn']}-IN seq {seq * 5} permit {prefix}")
    if s in TRANSIT:
        add("ip prefix-list NORTHLAKE-OUT seq 5 permit 198.18.0.0/17 le 24")
    add("!")

    if s in TRANSIT:
        add("ip route 198.18.0.0 255.255.128.0 Null0 name NORTHLAKE-AGGREGATE")
        add("!")

    # --- BGP ----------------------------------------------------------------
    ibgp_peers = [i for i in range(len(SITES)) if i != s]
    add(f"router bgp {NORTHLAKE_AS}")
    add(f" bgp router-id {loopback(s)}")
    add(" bgp log-neighbor-changes")
    add(" no bgp default ipv4-unicast")
    for i in ibgp_peers:
        add(f" neighbor {loopback(i)} remote-as {NORTHLAKE_AS}")
        add(f" neighbor {loopback(i)} description iBGP {hostname(i)}")
        add(f" neighbor {loopback(i)} update-source Loopback0")
    if s in TRANSIT:
        _, peer_ip, transit_as = TRANSIT[s]
        add(f" neighbor {peer_ip} remote-as {transit_as}")
        add(f" neighbor {peer_ip} description TRANSIT AS{transit_as}")
    for c in customers:
        add(f" neighbor {c['peer_ip']} remote-as {c['asn']}")
        add(f" neighbor {c['peer_ip']} description {c['type']} AS{c['asn']}")
    add(" !")
    add(" address-family ipv4 unicast")
    if s in TRANSIT:
        add("  network 198.18.0.0 mask 255.255.128.0")
    for i in ibgp_peers:
        add(f"  neighbor {loopback(i)} activate")
        add(f"  neighbor {loopback(i)} next-hop-self")
    if s in TRANSIT:
        _, peer_ip, _ = TRANSIT[s]
        add(f"  neighbor {peer_ip} activate")
        add(f"  neighbor {peer_ip} prefix-list NORTHLAKE-OUT out")
    for c in customers:
        add(f"  neighbor {c['peer_ip']} activate")
        if c is not no_prefix_list_customer:
            add(f"  neighbor {c['peer_ip']} prefix-list CUST-AS{c['asn']}-IN in")
    add(" exit-address-family")
    add("!")

    # --- Management lines ---------------------------------------------------
    add("line con 0")
    add(" logging synchronous")
    add("line vty 0 4")
    add(" access-class MGMT-ACCESS in")
    add(" exec-timeout 10 0")
    add(" transport input telnet ssh" if problem == "telnet" else " transport input ssh")
    add("!")
    add("end")

    details = {
        "no_urpf": lambda: f"{first_single['interface']} (CUSTOMER-SINGLE AS{first_single['asn']}) has no uRPF",
        "no_acl": lambda: f"{first_multi['interface']} (CUSTOMER-MULTI AS{first_multi['asn']}): ACL defined but not applied",
        "telnet": lambda: "line vty 0 4: transport input telnet ssh",
        "http_server": lambda: "ip http server",
        "no_prefix_list": lambda: f"neighbor {customers[0]['peer_ip']} (AS{customers[0]['asn']}) has no inbound prefix-list",
    }
    return "\n".join(out) + "\n", details[problem]() if problem else None


def main():
    customers = load_customers()
    by_site = defaultdict(list)
    for i, c in enumerate(customers):
        by_site[i % len(SITES)].append(c)

    CONFIG_DIR.mkdir(exist_ok=True)
    for s in range(len(SITES)):
        text, planted = render(s, by_site[s])
        path = CONFIG_DIR / f"{hostname(s)}.cfg"
        path.write_text(text)
        print(f"{path.name:<22} {len(by_site[s])} customers  planted: {planted or 'none'}")


if __name__ == "__main__":
    main()
