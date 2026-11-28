"""Generate sample RPKI data for the Northlake Fiber routing prototype.

Writes two CSV files next to this script:

  roas.csv           - Route Origin Authorizations (ROAs): which AS may
                       originate a prefix, and how specific it may get.
  announcements.csv  - BGP announcements Northlake sees: a prefix, the AS
                       that originated it, and where it came from.

All addresses come from documentation / benchmarking ranges, and all AS
numbers other than Northlake's own are private ASNs, so nothing here
belongs to a real network. A fixed random seed makes every run identical.
"""

import csv
import ipaddress
import random
from pathlib import Path

SEED = 64500                     # fixed seed -> same output every run
TOTAL_ANNOUNCEMENTS = 200
NORTHLAKE_AS = 64500
OUTPUT_DIR = Path(__file__).parent

# Address plan (198.18.0.0/15 is split in two halves).
NORTHLAKE_AGGREGATE = ipaddress.ip_network("198.18.0.0/17")  # Northlake + customers
CUSTOMER_POOL = ipaddress.ip_network("198.18.64.0/18")       # inside the aggregate
INTERNET_POOLS = [
    ipaddress.ip_network("198.18.128.0/17"),
    ipaddress.ip_network("198.19.0.0/16"),
]

# A customer that announces its /22 plus one /24 inside it. The /22 ROA
# keeps max length 22; the /24 gets its own exact ROA (RFC 9319: don't
# widen max length, authorize only the prefixes actually announced).
BAD_CUSTOMER_AS = 65001
BAD_CUSTOMER_BLOCK = ipaddress.ip_network("198.18.64.0/22")
BAD_CUSTOMER_EXTRA = ipaddress.ip_network("198.18.65.0/24")

NUM_OTHER_CUSTOMERS = 24          # BGP-speaking customers besides the bad one

# Private ASN ranges (RFC 6996 allows 64512-65534).
CUSTOMER_ASNS = range(65002, 65002 + NUM_OTHER_CUSTOMERS)
INTERNET_ASN_RANGE = range(64512, 65000)  # kept apart from customer ASNs


def roa(prefix, max_length, origin_as):
    return {"prefix": str(prefix), "max_length": max_length, "origin_as": origin_as}


def announcement(prefix, origin_as, source):
    return {"prefix": str(prefix), "origin_as": origin_as, "source": source}


def build_northlake(roas, announcements):
    """Northlake's own space. Every announcement here is valid."""
    infra = ipaddress.ip_network("198.18.0.0/20")
    roas.append(roa(NORTHLAKE_AGGREGATE, 17, NORTHLAKE_AS))
    roas.append(roa(infra, 24, NORTHLAKE_AS))  # infra may be split down to /24

    announcements.append(announcement(NORTHLAKE_AGGREGATE, NORTHLAKE_AS, "northlake"))
    announcements.append(announcement("198.18.0.0/22", NORTHLAKE_AS, "northlake"))
    announcements.append(announcement("198.18.4.0/24", NORTHLAKE_AS, "northlake"))
    announcements.append(announcement("198.18.5.0/24", NORTHLAKE_AS, "northlake"))


def build_customers(rng, roas, announcements):
    """Customers announcing space Northlake assigned to them."""
    # The customer with a /22 and a more-specific /24 (formerly the planted
    # problem). The /24 has its own ROA instead of a wider max length.
    roas.append(roa(BAD_CUSTOMER_BLOCK, 22, BAD_CUSTOMER_AS))
    roas.append(roa(BAD_CUSTOMER_EXTRA, 24, BAD_CUSTOMER_AS))
    announcements.append(announcement(BAD_CUSTOMER_BLOCK, BAD_CUSTOMER_AS, "customer"))
    announcements.append(announcement(BAD_CUSTOMER_EXTRA, BAD_CUSTOMER_AS, "customer"))

    # Everyone else gets a /24 or /23, allocated one after another.
    cursor = int(BAD_CUSTOMER_BLOCK.broadcast_address) + 1
    for asn in CUSTOMER_ASNS:
        length = rng.choice([24, 24, 24, 23])
        size = 2 ** (32 - length)
        start = ((cursor + size - 1) // size) * size   # round up to a block boundary
        block = ipaddress.ip_network((start, length))
        assert block.subnet_of(CUSTOMER_POOL), "ran out of customer space"
        cursor = start + size

        if length == 23 and rng.random() < 0.5:
            # ROA allows /24s, and the customer announces the /23 plus one /24.
            roas.append(roa(block, 24, asn))
            announcements.append(announcement(block, asn, "customer"))
            announcements.append(
                announcement(rng.choice(list(block.subnets(new_prefix=24))), asn, "customer")
            )
        else:
            roas.append(roa(block, length, asn))
            announcements.append(announcement(block, asn, "customer"))


def build_internet(rng, roas, announcements, count):
    """Routes learned from the internet, with a known mix of problems."""
    asns = rng.sample(INTERNET_ASN_RANGE, 100)

    def other_as(owner):
        return rng.choice([a for a in asns if a != owner])

    n_wrong = round(count * 0.10)
    n_long = round(count * 0.10)
    n_no_roa = round(count * 0.10)

    # The three documentation /24s, each with a fixed role.
    owner = rng.choice(asns)
    roas.append(roa("192.0.2.0/24", 24, owner))
    announcements.append(announcement("192.0.2.0/24", owner, "internet"))      # valid

    owner = rng.choice(asns)
    roas.append(roa("198.51.100.0/24", 24, owner))
    announcements.append(announcement("198.51.100.0/24", other_as(owner), "internet"))  # wrong origin

    announcements.append(announcement("203.0.113.0/24", rng.choice(asns), "internet"))  # no ROA

    # The rest come from /23 blocks of the benchmarking range.
    remaining = count - 3
    categories = (
        ["wrong_origin"] * (n_wrong - 1)
        + ["too_long"] * n_long
        + ["no_roa"] * (n_no_roa - 1)
    )
    categories += ["valid"] * (remaining - len(categories))
    rng.shuffle(categories)

    blocks = [b for pool in INTERNET_POOLS for b in pool.subnets(new_prefix=23)]
    rng.shuffle(blocks)

    for category, block in zip(categories, blocks):
        owner = rng.choice(asns)
        if category == "valid":
            max_len = rng.choice([23, 24])
            roas.append(roa(block, max_len, owner))
            if max_len == 24 and rng.random() < 0.5:
                prefix = rng.choice(list(block.subnets(new_prefix=24)))
            else:
                prefix = block
            announcements.append(announcement(prefix, owner, "internet"))
        elif category == "wrong_origin":
            roas.append(roa(block, rng.choice([23, 24]), owner))
            announcements.append(announcement(block, other_as(owner), "internet"))
        elif category == "too_long":
            roas.append(roa(block, 23, owner))
            prefix = rng.choice(list(block.subnets(new_prefix=24)))
            announcements.append(announcement(prefix, owner, "internet"))
        else:  # no_roa: announce it, but publish no ROA
            announcements.append(announcement(block, owner, "internet"))

    return {"valid": categories.count("valid") + 1,
            "wrong_origin": n_wrong, "too_long": n_long, "no_roa": n_no_roa}


def write_csv(path, fieldnames, rows):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main():
    rng = random.Random(SEED)
    roas, local, internet = [], [], []

    build_northlake(roas, local)
    build_customers(rng, roas, local)
    mix = build_internet(rng, roas, internet, TOTAL_ANNOUNCEMENTS - len(local))
    rng.shuffle(internet)  # so problem routes aren't grouped together

    roas.sort(key=lambda r: ipaddress.ip_network(r["prefix"]))
    announcements = local + internet

    write_csv(OUTPUT_DIR / "roas.csv", ["prefix", "max_length", "origin_as"], roas)
    write_csv(OUTPUT_DIR / "announcements.csv", ["prefix", "origin_as", "source"], announcements)

    print(f"Wrote {len(roas)} ROAs to roas.csv")
    print(f"Wrote {len(announcements)} announcements to announcements.csv")
    print(f"  northlake: {sum(a['source'] == 'northlake' for a in announcements)}")
    print(f"  customer:  {sum(a['source'] == 'customer' for a in announcements)}"
          f" (incl. {BAD_CUSTOMER_EXTRA} from AS{BAD_CUSTOMER_AS}, now with its own ROA)")
    print(f"  internet:  {len(internet)}  {mix}")


if __name__ == "__main__":
    main()
