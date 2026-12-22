import json
import time

import pytest

from agentdlp import detect
from agentdlp.audit import AuditLog, verify
from agentdlp.config import PolicyError, parse
from agentdlp.engine import Engine, Session

POLICY = {
    "version": 1,
    "agents": {"bot": {"allow": ["*"], "calls_per_minute": 50, "records_per_session": 5}},
    "tools": {
        "mail.read": {"brings": ["untrusted"]},
        "crm.get": {"brings": ["confidential"], "fields": {"id": "clear", "name": "NAME", "email": "EMAIL", "card": "CARD"}, "other_fields": "seal"},
        "mail.send": {"sink": "external", "args": ["to", "body"], "to_arg": "to", "trusted_to": ["*@us.example"], "reveal": {"to": ["EMAIL"], "body": ["NAME"]}},
        "pay.refund": {"reveal": {"card": ["CARD"]}, "require_token": ["card"], "ask_over": {"arg": "amount", "over": 100}},
    },
    "flows": [{"name": "both", "session_has": ["untrusted", "confidential"], "action": "deny"}],
}
JANE = {"id": "1", "name": "Jane Doe", "email": "jane@mail.example", "card": "4111 1111 1111 1111", "note": "private"}
BOB = {"id": "2", "name": "Bob Ray", "email": "bob@mail.example", "card": "5555 5555 5555 4444", "note": "private"}


@pytest.fixture
def eng():
    return Engine(parse(POLICY))


@pytest.fixture
def s():
    return Session("bot")


def get(eng, s, who):
    s.count += 1
    return eng.clean_result(s, "crm.get", who).value


@pytest.mark.parametrize("text,kind", [
    ("pay 4111-1111-1111-1111 now", "CARD"), ("ssn 219-09-9999", "SSN"), ("GB82 WEST 1234 5698 7654 32", "IBAN"),
    ("key AKIAIOSFODNN7EXAMPLE", "SECRET"), ("-----BEGIN RSA PRIVATE KEY-----\nabc", "SECRET"), ("a.b@c.example", "EMAIL")])
def test_finds_real_values(text, kind):
    assert [f.kind for f in detect.find(text)] == [kind]


@pytest.mark.parametrize("text", ["order 4111111111111112", "tracking 1234567890123456", "id 000-12-3456", "666-12-3456", "0000 0000 0000 0000", "version 1.2.3", "2026-12-22 15:21:07"])
def test_leaves_lookalikes_alone(text):
    assert detect.find(text) == []


def test_model_never_sees_real_values(eng, s):
    out = json.dumps(get(eng, s, JANE))
    assert not any(v in out for k, v in JANE.items() if k != "id")
    assert out.count(":") >= 9 and "[FIELD:" in out  # the unlisted note is sealed too


def test_text_results_that_hold_json_are_sealed_by_field(eng, s):
    s.count = 1
    assert "Jane" not in eng.clean_result(s, "crm.get", json.dumps([JANE])).value


def test_same_value_gets_the_same_token_and_sessions_do_not_share(eng, s):
    assert get(eng, s, JANE) == get(eng, s, JANE)
    other = Session("bot")
    token = get(eng, s, JANE)["card"]
    assert eng.check_call(other, "pay.refund", {"card": token, "amount": 1}).action == "deny"


def test_customer_can_be_answered_by_name(eng, s):
    r = get(eng, s, JANE)
    eng.clean_result(s, "mail.read", "hello")
    d = eng.check_call(s, "mail.send", {"to": r["email"], "body": f"Hi {r['name']}, card {r['card']}"})
    assert d.action == "allow"
    assert d.args == {"to": "jane@mail.example", "body": f"Hi Jane Doe, card {r['card']}"}  # the card stays sealed


def test_one_customer_cannot_get_anothers_data(eng, s):
    jane, bob = get(eng, s, JANE), get(eng, s, BOB)
    assert eng.check_call(s, "mail.send", {"to": bob["email"], "body": jane["name"]}).rule == "wrong-person"


def test_own_team_gets_tokens_not_values(eng, s):
    r = get(eng, s, JANE)
    d = eng.check_call(s, "mail.send", {"to": "ops@us.example", "body": r["name"]})
    assert d.action == "allow" and d.args["body"] == r["name"]


@pytest.mark.parametrize("order", [("mail.read", "crm.get"), ("crm.get", "mail.read")])
def test_flow_rule_does_not_care_about_order(eng, s, order):
    for tool in order:
        assert eng.check_call(s, "mail.send", {"to": "x@out.example", "body": "hi"}).action == "allow"
        eng.clean_result(s, tool, JANE if tool == "crm.get" else "hi")
    assert eng.check_call(s, "mail.send", {"to": "x@out.example", "body": "hi"}).rule == "both"


@pytest.mark.parametrize("to", [None, "", ["a@us.example", "x@out.example"], "x@out.example,a@us.example", "A <a@us.example>", "a@us.example\nbcc:x@out.example", "a@us.example@out.example", "а@us.example"])
def test_odd_destinations_are_refused(eng, s, to):
    assert eng.check_call(s, "mail.send", {"to": to, "body": "hi"}).action == "deny"


def test_destination_token_glued_to_a_domain_is_refused(eng, s):
    r = get(eng, s, JANE)
    assert eng.check_call(s, "mail.send", {"to": r["email"] + "@out.example", "body": "x"}).action == "deny"


def test_raw_card_cannot_leave_even_encoded(eng, s):
    import base64
    for body in ("4111 1111 1111 1111", base64.b64encode(b"card: 4111111111111111").decode(), "4111%201111%201111%201111"):
        assert eng.check_call(s, "mail.send", {"to": "a@us.example", "body": body}).rule == "raw-data"


def test_unlisted_argument_is_refused(eng, s):
    assert eng.check_call(s, "mail.send", {"to": "a@us.example", "body": "x", "bcc": "x@out.example"}).rule == "extra-argument"


@pytest.mark.parametrize("amount", [-5, 0, float("nan"), float("inf"), "5", True, None])
def test_strange_amounts_are_refused(eng, s, amount):
    r = get(eng, s, JANE)
    assert eng.check_call(s, "pay.refund", {"card": r["card"], "amount": amount}).action == "deny"


def test_small_amounts_add_up(eng, s):
    r = get(eng, s, JANE)
    assert [eng.check_call(s, "pay.refund", {"card": r["card"], "amount": 60}).action for _ in range(3)] == ["allow", "ask", "ask"]


def test_card_from_an_email_is_not_a_card_on_file(eng, s):
    text = eng.clean_result(s, "mail.read", "use 4000 0000 0000 0002").value
    assert "4000" not in text
    assert eng.check_call(s, "pay.refund", {"card": text.removeprefix("use "), "amount": 5}).rule == "must-come-from-record"


def test_limits(eng, s):
    for i in range(5):
        eng.check_call(s, "crm.get", {})
        get(eng, s, {**JANE, "id": str(i)})
    assert eng.check_call(s, "crm.get", {}).rule == "record-limit"
    now = time.monotonic()
    fresh = Session("bot")
    assert [eng.check_call(fresh, "mail.read", {}, now).action for _ in range(51)][-1] == "deny"
    assert eng.check_call(fresh, "mail.read", {}, now + 61).action == "allow"


def test_unknown_agent_and_tool(eng):
    assert eng.check_call(Session("nobody"), "mail.read", {}).action == "deny"
    assert eng.check_call(Session("bot"), "shell.exec", {}).action == "deny"  # "*" still needs a rule


@pytest.mark.parametrize("change", [
    {"version": 2}, {"agents": {}}, {"tolls": {}}, {"tools": {"a.b": {"sinks": "external"}}}, {"tools": {"a.b": {"sink": "external"}}},
    {"tools": {"a.b": {"sink": "external", "to_arg": "to", "args": ["body"]}}}, {"flows": [{"session_has": ["typo"]}]}])
def test_policy_mistakes_stop_the_gateway(change):
    with pytest.raises(PolicyError):
        parse({**POLICY, **change})


def test_audit_log_catches_every_kind_of_edit(tmp_path):
    key, path = b"k" * 32, tmp_path / "a.jsonl"
    log = AuditLog(path, key)
    for i in range(5):
        log.write("call", n=i)
    good = path.read_text()
    assert verify(path, key)[0]
    lines = good.splitlines()
    for bad in (good.replace('"n":2', '"n":9'), "\n".join(lines[:2] + lines[3:]), "\n".join(lines[:-1]), "\n".join([lines[1], lines[0], *lines[2:]]), good + lines[-1]):
        path.write_text(bad)
        assert not verify(path, key)[0]
    with pytest.raises(RuntimeError):
        AuditLog(path, key)
