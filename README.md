# Northlake Fiber routing policy checks

A prototype pipeline for Northlake Fiber (AS64500), a regional ISP with about 60 business customers. It checks routing data and router configs against a small set of routing-security rules, and runs those checks automatically on every pull request.

Everything here is synthetic. No real networks, customers or devices are involved.

## What the pipeline does

| Check | File | What it checks | MANRS action |
|---|---|---|---|
| Route Origin Validation | `rov_validate.py` | Labels every BGP announcement Valid, Invalid or NotFound against the ROAs, following RFC 6811. Fails if any Northlake or customer route is not Valid. | **Action 4, Global Validation:** our own and our customers' routes must have correct ROAs. Labelling internet routes also supports **Action 1, Filtering** (ROV-based filtering). |
| Customer prefix-lists | `lint_configs.py`, rule 5 | Every customer BGP neighbor has an inbound prefix-list. The list must exist and must not permit 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 0.0.0.0/0. | **Action 1, Filtering:** prevent incorrect routing information from propagating. |
| Anti-spoofing on single-homed customers | `lint_configs.py`, rule 1 | Every `CUSTOMER-SINGLE` interface has strict uRPF (`reachable-via rx`). | **Action 2, Anti-spoofing** |
| Anti-spoofing on multihomed customers | `lint_configs.py`, rule 2 | Every `CUSTOMER-MULTI` interface has an inbound source ACL. Loose uRPF alone does not count, and strict uRPF is not allowed, because it would drop legitimate traffic arriving over the customer's other provider. | **Action 2, Anti-spoofing** |
| Management access | `lint_configs.py`, rules 3 and 4 | No telnet (or `transport input all`), no `ip http server`, and an `access-class` on every vty line. | Not a MANRS action. This is general device hardening. |
| Classifier unit tests | `tests/test_rov.py` | Six hand-worked RFC 6811 cases run against the classifier directly. | Supports the ROV check above. |

MANRS **Action 3, Coordination** (keeping contact details current, for example in PeeringDB) is not covered.

### Files

| File | Purpose |
|---|---|
| `generate_data.py` | Writes `roas.csv` and `announcements.csv` |
| `generate_configs.py` | Writes the six site configs in `configs/` from the CSVs |
| `rov_validate.py` | Route origin validation |
| `lint_configs.py` | Config linter |
| `tests/test_rov.py`, `pytest.ini` | Unit tests |
| `.github/workflows/policy-checks.yml` | CI workflow |

## How the synthetic data was created

**Routing data (`generate_data.py`).** A fixed random seed (`SEED = 64500`) makes every run identical. The script writes 180 ROAs and 200 announcements:

- **Northlake (4 announcements, all valid):** the aggregate `198.18.0.0/17`, plus infrastructure space in `198.18.0.0/20`.
- **Customers (27 announcements, all valid):** 25 BGP customers, AS65001–AS65025, in `198.18.64.0/18`.
- **Internet (169 announcements):** about 10% have the wrong origin AS, about 10% are longer than the ROA allows, about 10% have no covering ROA, and the rest are valid.

**Addresses.** Routed prefixes use only the documentation ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24` and the benchmarking range `198.18.0.0/15`. RFC 1918 space (10.x) is used only for point-to-point link addresses in the configs.

**AS numbers.** Customers and internet networks use private ASNs (64512–65534). Transit providers are AS65510 and AS65520. AS64500 itself is a documentation ASN (RFC 5398), not a private one.

**Configs (`generate_configs.py`).** The script reads the CSVs, so each customer's prefix-list and ACL contain that customer's real prefixes. It creates six sites: harbor, mill, ridge, lakeside, station and pine. Each config has a management section, a backbone ring, transit at harbor and lakeside, customer interfaces tagged `CUSTOMER-SINGLE` or `CUSTOMER-MULTI`, and `router bgp 64500` with full-mesh iBGP. Multihomed customers' ACLs also permit the customer's link address, because without it the ACL would block the customer's own BGP session.

**Planted problems.** One customer ROA problem was planted in the routing data, and five problems were planted in the configs, so the checks had something to find. All of them have since been fixed (see below). The `PLANTED` table in `generate_configs.py` is now empty, and the original entries are kept as comments so the problems can be planted again for testing.

## Running it

### Locally

Tested with Python 3.15 and pytest 9.2.0.

```
python -m pip install pytest
python -m pytest -v        # unit tests
python rov_validate.py     # exit code 1 if any Northlake/customer route is not Valid
python lint_configs.py     # exit code 1 if any config rule fails
```

To rebuild the data, run `python generate_data.py` and then `python generate_configs.py`, in that order. **Regenerating the configs overwrites hand edits** in `configs/`.

### CI

`.github/workflows/policy-checks.yml` runs on every pull request and every push to `main`. Its job is named **`policy-checks`**, and GitHub shows it as the check *Policy checks / policy-checks*. The job does the following:

1. Checks out the code and sets up Python 3.15.
2. Installs pytest 9.2.0.
3. Runs pytest, `rov_validate.py` and `lint_configs.py`.

Any non-zero exit code fails the job. The validator and linter run even if an earlier step failed, so one run shows every problem. The workflow has read-only access to the repository.

Pushing a branch on its own does **not** run CI. Open a pull request to have the branch checked.

## Key prompts used

These are paraphrased from the session that built this repo, in order:

1. "Create a Python script called `generate_data.py` that writes `roas.csv` and `announcements.csv` … about 200 announcements and a fixed random seed … private AS numbers … documentation and benchmarking ranges … about 10% wrong origin, about 10% longer than max length, some with no covering ROA … one deliberate problem: a customer /24 under a /22 ROA whose max length is /22."
2. "Write `rov_validate.py` … classify every announcement as Valid, Invalid or NotFound using the RFC 6811 rules … use Python's ipaddress module, not text matching … print the reason for every Invalid … exit with an error code if any northlake or customer announcement is not Valid."
3. "Fix the planted customer /24 the way RFC 9319 recommends: don't widen the /22's max length. Add a separate ROA for just that /24."
4. "Install pytest and create `tests/test_rov.py`. Test the classifier directly with these cases I worked out by hand."
5. "Create 6 synthetic Cisco-style router config files … CUSTOMER-SINGLE … strict uRPF … CUSTOMER-MULTI … inbound access-group … plant these problems …"
6. "Write `lint_configs.py` … Each rule must only look inside its own interface or section. Then run it and compare the results to your planted-problem table."
7. "Fix all the planted problems in the configs so the linter passes."
8. "Add a GitHub Actions workflow … set this folder up as a git repository … push to the main branch. Explain each git command as you run it."
9. "Create a new branch called add-customer-acme … leave out the uRPF statement and the inbound prefix-list, like a rushed Friday change … I want CI to catch it."
10. "Add strict uRPF and a prefix-list that permits only the customer's /24, commit, and push to the same branch."

## What went wrong and how it was fixed

### Problems planted on purpose

| Problem | Caught by | Fix |
|---|---|---|
| AS65001 announced `198.18.65.0/24`, but its ROA was `198.18.64.0/22` with max length 22 | `rov_validate.py`: "length 24 exceeds max length 22" | Added a separate ROA, `198.18.65.0/24` with max length 24, AS65001. We did not widen the /22's max length, because that would also have authorized the three /24s the customer doesn't announce (RFC 9319). The fix is in `generate_data.py`, so it survives a re-run. |
| mill Gi0/1/0 (AS65002) had no uRPF | linter rule 1 | Strict uRPF restored |
| ridge Gi0/1/1 (AS65009): ACL defined but not applied | linter rule 2 | `ip access-group … in` applied |
| lakeside vty lines allowed telnet | linter rule 3 | `transport input ssh` |
| station had `ip http server` enabled | linter rule 3 | `no ip http server` |
| pine neighbor 10.1.5.1 (AS65006): prefix-list defined but not applied | linter rule 5 | Prefix-list applied inbound |

The config fixes were made by emptying the `PLANTED` table and regenerating, not by editing the `.cfg` files, so a re-run won't bring the problems back.

### The Acme change

A new customer, Acme (AS65026), was added to `nl-mill-rtr1.cfg` on branch `add-customer-acme`, deliberately without uRPF or an inbound prefix-list. The linter was not run first. CI failed on the pull request. The fix added strict uRPF to Gi0/1/4 and a prefix-list, `CUST-AS65026-IN`, that permits only `198.18.101.0/24`, applied inbound on neighbor 10.1.1.9. CI then passed.

### Real issues hit along the way

- **Pushing a branch didn't start CI.** The workflow runs only on pull requests and pushes to `main`, so the Acme branch wasn't checked until a pull request was opened.
- **The remote URL had a placeholder.** The URL given was `YOUR-USERNAME/...`, and the GitHub CLI wasn't installed to look up the account. The push waited until the real username was supplied, rather than guessing.
- **A test case was cut off.** Case 6 in the hand-worked table ended at "Inv". It was assumed to mean Invalid (wrong AS), which is also the RFC 6811 result.
- **The test data used some real address space.** `203.0.112.0/22` in the unit tests reaches outside documentation space; only `203.0.113.0/24` is documentation space. That's harmless, because the values exist only in memory during tests.
- **The documentation and benchmarking ranges are also bogons.** They sit on standard bogon lists too, so a real bogon filter would drop this whole dataset. The linter deliberately doesn't treat them as bogons.
- **Line-ending warnings.** Git warned about LF/CRLF conversion on Windows. This is harmless: Git normalizes line endings, and CI on Linux reads the files correctly.

No bugs were found in the scripts' own logic during the session. As an extra check, the linter was run against 14 edited copies of a clean config, covering rule paths the planted problems didn't reach, and gave the expected result in every case. Those cases are not yet saved as pytest tests.

### Still open

- **Acme has no ROA.** The only ROA covering `198.18.101.0/24` is Northlake's `198.18.0.0/17` (AS64500, max length 17), so Acme's announcement from AS65026 would be RPKI Invalid. It needs a ROA for `198.18.101.0/24` with max length 24, AS65026. The validator doesn't catch this, because the Acme route isn't in `announcements.csv`.
- **Acme exists only in the hand-edited `.cfg`.** Running `generate_configs.py` again would remove it. It should be added to the generator and the CSVs.

## Before production use

### Needed

- **Real RPKI data.** Replace `roas.csv` with Validated ROA Payloads from a relying-party validator such as Routinator (or rpki-client or FORT), which can output JSON or CSV. Run at least two validators. Have routers enforce ROV through RTR (RFC 8210), not only CI.
- **Real route data.** Replace `announcements.csv` with what routers actually advertise and receive, for example from BMP, `show bgp` output, or route collectors.
- **ROA management.** Create and maintain ROAs through the RIR (for example ARIN's hosted RPKI). Make a ROA a required step when a customer is added, so the Acme gap can't happen.
- **Real config parsing.** The linter reads simplified, generated configs.
  - Pull running configs from devices, for example over SSH, NETCONF or RESTCONF.
  - Use a real parser or modeling tool, such as ciscoconfparse or Batfish.
  - Handle peer-groups, route-maps, templates, IPv6 and vendor differences.
  - Don't rely only on description tags to tell which ports face customers.
- **Fuller filtering.**
  - Generate customer prefix-lists from IRR data (for example with bgpq4).
  - Add max-prefix limits and IPv6 equivalents.
  - Evaluate prefix-lists in order, not one entry at a time.
  - Check that every referenced ACL exists and what it actually permits.
- **Protecting deployment secrets.**
  - Keep credentials out of the repository and configs.
  - Use GitHub Actions secrets or OIDC with a secrets manager, and protected environments with required approvals.
  - Give the deploy account least-privilege access through AAA/TACACS+.
- **Repository controls.** Use branch protection on `main` with `policy-checks` as a required check, required review, and no direct pushes.
- **Staged deploy and rollback.**
  - Deploy to one canary site first, in a maintenance window.
  - Run pre- and post-change checks (BGP sessions up, expected prefixes received, no traffic drops).
  - Keep config archives with a tested rollback (for example `configure replace` on IOS), and roll back automatically if post-checks fail.
- **Monitoring.** Alert on BGP hijacks and route leaks of Northlake space using public route collectors (for example RIPE RIS or BGP alerting services), and on ROV-Invalid routes appearing in Northlake's own tables.

### Not covered

- DDoS mitigation (RTBH, FlowSpec, scrubbing)
- Vulnerability patching and OS upgrades on routers
- BGP session protection (TCP-AO or MD5, GTSM)
- Route-leak prevention beyond prefix-lists (BGP roles per RFC 9234, ASPA)
- AAA, logging, NTP and SNMP hardening, and control-plane policing
- MANRS Action 3, Coordination
- Physical security and out-of-band management
