"""Public contract tests for organisation policy inheritance."""

from __future__ import annotations

import hashlib

import pytest

from orgpol import (
    advance_check,
    allowed,
    effective,
    open_check,
    parse_policy,
    policy_digest,
    run_check,
    verify_digest,
)

LOC = "constraints/gcp.resourceLocations"
KEY = "constraints/gcp.disableServiceAccountKeyCreation"
POLICY = "\n".join([
    "root|" + LOC + "|allow|us,eu,us-east1|",
    "root|" + LOC + "|deny|us-east1|",
    "root/eng|" + LOC + "|allow|us,us-east1|alice@corp",
    "root/eng|" + KEY + "|enforce|true|",
    "root/eng/team|" + KEY + "|enforce|false|",
])


def canonical(rule):
    return "|".join((rule["path"], rule["constraint"], rule["mode"],
                     ",".join(rule["values"]), ",".join(rule["exempt"])))


def digest_for(text):
    rules = parse_policy(text)["rules"]
    return hashlib.sha256("\n".join(sorted(canonical(rule) for rule in rules)).encode("utf-8")).hexdigest()


def test_policy_shape_names_and_modes() -> None:
    policy = parse_policy(POLICY)
    assert len(policy["rules"]) == 5
    assert policy["rules"][2]["exempt"] == ("alice@corp",)
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("|allow|us,eu,us-east1|", "|Allow|us,eu,us-east1|"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace(LOC, "resourceLocations"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace(LOC, "orgpolicy/gcp.resourceLocations"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("|allow|us,eu,us-east1|", "|allow|us,eu,US|"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace(LOC, "constraints/gcp..resourceLocations"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.split("\n")[0] + "|extra")
    with pytest.raises(ValueError):
        parse_policy("eng|" + LOC + "|allow|us|")


def test_list_values_intersect_across_ancestors() -> None:
    policy = parse_policy(POLICY)
    assert effective(policy, "root/eng/team", LOC, "bob@corp") == ("us",)
    assert effective(policy, "root/fin", LOC, "bob@corp") == ("eu", "us")
    assert effective(policy, "root/eng", LOC, "bob@corp") == ("us",)
    assert effective(policy, "root/eng/team", LOC, "alice@corp") == ("eu", "us")
    assert allowed(policy, "root/eng/team", LOC, "eu", "alice@corp") is True
    assert allowed(policy, "root/eng/team", LOC, "eu", "bob@corp") is False


def test_boolean_takes_the_deepest_node() -> None:
    policy = parse_policy(POLICY)
    assert effective(policy, "root/eng/team", KEY, "bob@corp") is False
    assert effective(policy, "root/eng/other", KEY, "bob@corp") is True
    assert allowed(policy, "root/eng/other", KEY, "true", "bob@corp") is True
    shallow = POLICY.replace("root/eng/team|" + KEY + "|enforce|false|", "")
    assert effective(parse_policy(shallow), "root/eng/team", KEY, "bob@corp") is True
    with pytest.raises(ValueError):
        effective(policy, "root/fin", KEY, "bob@corp")


def test_deny_values_are_subtracted_and_digest_is_ordered() -> None:
    policy = parse_policy(POLICY)
    assert allowed(policy, "root/fin", LOC, "us-east1", "bob@corp") is False
    assert allowed(policy, "root/fin", LOC, "us", "bob@corp") is True
    digest = policy_digest(policy)
    assert digest == digest_for(POLICY)
    assert policy_digest(parse_policy("\n".join(reversed(POLICY.split("\n"))))) == digest
    assert verify_digest(policy, digest.upper()) is True
    flipped = digest[:-1] + ("0" if digest[-1] != "0" else "1")
    assert verify_digest(policy, flipped) is False
    with pytest.raises(ValueError):
        verify_digest(policy, digest[:63])


def test_run_walks_every_stage() -> None:
    digest = digest_for(POLICY)
    assert run_check(POLICY, "root/eng/team", "bob@corp", LOC, "us", digest) == {
        "verdict": "allow",
        "stage": "verdict",
        "reason": "",
        "constraint": LOC,
        "allowed": True,
        "values": ("us",),
        "digest_ok": True,
    }
    session = open_check(POLICY, "root/eng/team", "bob@corp", LOC, "us", digest)
    with pytest.raises(ValueError):
        advance_check(session, "resolve")
    assert session["stage"] == "ingest"



