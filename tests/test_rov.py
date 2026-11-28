"""Hand-worked RFC 6811 cases for the classifier in rov_validate.py."""

import ipaddress

import pytest

from rov_validate import validate


def roa(prefix, max_length, origin_as):
    return {"prefix": ipaddress.ip_network(prefix),
            "max_length": max_length, "origin_as": origin_as}


def route(prefix, origin_as):
    return {"prefix": ipaddress.ip_network(prefix),
            "origin_as": origin_as, "source": "test"}


ROA_22 = roa("203.0.112.0/22", 22, 64500)
ROA_DOC_24 = roa("198.51.100.0/24", 24, 64501)

# (roas, announcement, expected state, text expected in the Invalid reason)
CASES = {
    "1-exact-match": (
        [ROA_22], route("203.0.112.0/22", 64500), "Valid", None),
    "2-too-long": (
        [ROA_22], route("203.0.113.0/24", 64500), "Invalid",
        "length 24 exceeds max length 22"),
    "3-wrong-as": (
        [ROA_DOC_24], route("198.51.100.0/24", 64510), "Invalid",
        "origin AS64510 is not the authorized AS64501"),
    "4-not-found": (
        [ROA_22, ROA_DOC_24], route("192.0.2.0/24", 64502), "NotFound", None),
    "5-second-roa-matches": (
        [ROA_22, roa("203.0.113.0/24", 24, 64500)],
        route("203.0.113.0/24", 64500), "Valid", None),
    "6-length-ok-wrong-as": (
        [roa("203.0.112.0/22", 24, 64500)],
        route("203.0.113.0/24", 64999), "Invalid",
        "origin AS64999 is not the authorized AS64500"),
}


@pytest.mark.parametrize("roas, announcement, expected, reason_text",
                         CASES.values(), ids=CASES.keys())
def test_classifier(roas, announcement, expected, reason_text):
    state, reasons = validate(announcement, roas)
    assert state == expected
    if expected == "Invalid":
        assert any(reason_text in r for r in reasons), reasons
    else:
        assert reasons == []
