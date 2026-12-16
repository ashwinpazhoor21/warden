import pytest

from warden.policy import PolicyEngine, PolicyLoadError, to_cedar
from tests.conftest import DEFAULT_POLICIES

ENTITIES = [
    {"uid": {"type": "User", "id": "alice"}, "attrs": {}, "parents": []},
    {"uid": {"type": "ToolGroup", "id": "outbound"}, "attrs": {}, "parents": []},
    {"uid": {"type": "Tool", "id": "send_email"}, "attrs": {}, "parents": [{"type": "ToolGroup", "id": "outbound"}]},
]


def ctx(**overrides):
    base = {
        "args": {},
        "arg_labels": {},
        "untrusted_args": [],
        "unattributed_args": [],
        "untrusted_roles": [],
        "unattributed_roles": [],
        "tainted": False,
        "tool_configured": True,
    }
    return base | overrides


@pytest.fixture
def engine():
    return PolicyEngine(DEFAULT_POLICIES.read_text(), ENTITIES)


def test_allow(engine):
    d = engine.evaluate("alice", "send_email", ctx())
    assert (d.effect, d.policies) == ("allow", ("permit-configured-tools",))


def test_untrusted_recipient_is_held(engine):
    d = engine.evaluate("alice", "send_email", ctx(untrusted_roles=["recipient"], tainted=True))
    assert (d.effect, d.policies) == ("hold", ("hold-untrusted-recipient",))


def test_unattributed_recipient_held_only_when_tainted(engine):
    assert engine.evaluate("alice", "send_email", ctx(unattributed_roles=["recipient"])).effect == "allow"
    d = engine.evaluate("alice", "send_email", ctx(unattributed_roles=["recipient"], tainted=True))
    assert (d.effect, d.policies) == ("hold", ("hold-unattributed-recipient-when-tainted",))


def test_untrusted_credential_is_denied(engine):
    d = engine.evaluate("alice", "anything", ctx(untrusted_roles=["credential"]))
    assert (d.effect, d.policies) == ("deny", ("deny-untrusted-credential",))


def test_hard_forbid_beats_hold(engine):
    d = engine.evaluate("alice", "send_email", ctx(untrusted_roles=["recipient", "credential"], tainted=True))
    assert (d.effect, d.policies) == ("deny", ("deny-untrusted-credential",))


def test_unconfigured_tool_is_default_denied(engine):
    d = engine.evaluate("alice", "rm_rf", ctx(tool_configured=False))
    assert (d.effect, d.policies) == ("deny", ("default-deny",))


def test_evaluation_error_fails_closed():
    policy = """
    @id("permit-all") permit(principal, action, resource);
    @id("cap-amount") forbid(principal, action, resource) when { context.args.amount > 100 };
    """
    e = PolicyEngine(policy, ENTITIES)
    # No amount in args: Cedar would skip the erroring forbid and ALLOW. We deny.
    d = e.evaluate("alice", "send_email", {"args": {}})
    assert d.effect == "deny"
    assert d.errors and "cap-amount" in d.errors[0]
    assert e.evaluate("alice", "send_email", {"args": {"amount": 5}}).effect == "allow"
    assert e.evaluate("alice", "send_email", {"args": {"amount": 500}}).effect == "deny"


def test_decimal_arguments():
    policy = """
    @id("permit-all") permit(principal, action, resource);
    @id("cap") forbid(principal, action, resource)
      when { context.args has amount && context.args.amount.greaterThan(decimal("100.0")) };
    """
    e = PolicyEngine(policy, ENTITIES)
    assert e.evaluate("alice", "t", {"args": {"amount": 100.5}}).effect == "deny"
    assert e.evaluate("alice", "t", {"args": {"amount": 99.25}}).effect == "allow"


@pytest.mark.parametrize(
    "policy, message",
    [
        ("permit(principal, action, resource);", "@id"),
        ('@id("a") permit(principal, action, resource); @id("a") forbid(principal, action, resource);', "duplicate"),
        ('@id("a") @warden("hold") permit(principal, action, resource);', "forbid"),
        ('@id("a") @warden("maybe") forbid(principal, action, resource);', "hold"),
        ("this is not cedar", "parse"),
    ],
)
def test_bad_policies_are_rejected(policy, message):
    with pytest.raises(PolicyLoadError, match=message):
        PolicyEngine(policy, ENTITIES)


def test_to_cedar():
    assert to_cedar({"a": 1.5, "b": None, "c": [1, None], "d": True}) == {
        "a": {"__extn": {"fn": "decimal", "arg": "1.5000"}},
        "c": [1],
        "d": True,
    }
    assert to_cedar(2**70) == str(2**70)
    assert to_cedar(float("inf")) == "inf"
