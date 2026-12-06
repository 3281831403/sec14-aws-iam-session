"""Public acceptance tests for AWS session policy evaluation."""

from __future__ import annotations

import pytest

from awsiam import (
    STAGES,
    assume_role,
    compile_session,
    decide,
    evaluate_context,
    intersect_policies,
    profile,
    run_authorization,
)

ROLE = "arn:aws:iam::123456789012:role/path/AppRole"
GET = {"effect": "Allow", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::reports/*"], "conditions": {}}


def statement(effect="Allow", actions=None, resources=None, conditions=None):
    return {
        "effect": effect,
        "actions": actions or ["s3:GetObject"],
        "resources": resources or ["arn:aws:s3:::reports/*"],
        "conditions": {} if conditions is None else conditions,
    }


def session(identity=None, active=None, boundary=None, scp=None, max_duration=43200):
    return {
        "session": {
            "role_arn": ROLE,
            "max_duration": max_duration,
            "identity": [GET] if identity is None else identity,
            "session": [GET] if active is None else active,
            "boundary": [] if boundary is None else boundary,
            "scp": [] if scp is None else scp,
        }
    }


def request(duration=3600, chained=False, name="sess-1", arn=ROLE):
    return {"role_arn": arn, "duration": duration, "chained": chained, "session_name": name}


def context(action="s3:GetObject", resource="arn:aws:s3:::reports/a.csv", values=None):
    return {"action": action, "resource": resource, "values": {} if values is None else values}


def evaluated(document=None, ctx=None):
    parsed = compile_session(document or session())
    assumed = assume_role(parsed, request())
    return decide(evaluate_context(intersect_policies(assumed), ctx or context()))


def test_session_vocabulary_and_document_bounds():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["duration"] == [900, 43200] and front["chain_duration"] == 3600
    assert compile_session(session())["state"] == "parsed"
    assert compile_session(session(max_duration=900))["state"] == "parsed"
    assert compile_session(session(max_duration=43200))["state"] == "parsed"

    with pytest.raises(ValueError):
        compile_session(session(identity=[]))
    with pytest.raises(ValueError):
        compile_session(session(identity=[statement() for _ in range(7)]))
    with pytest.raises(ValueError):
        compile_session(session(identity=[statement(actions=["s3:GetObject*Extra"])]))
    with pytest.raises(ValueError):
        compile_session(session(identity=[statement(resources=["reports/*"])]))
    with pytest.raises(ValueError):
        compile_session(session(identity=[statement(conditions={"StringEquals": {"k": "v"}, "Regex": {"k": "v"}})]))
    with pytest.raises(ValueError):
        compile_session(session(identity=[statement(conditions={"Bool": {"aws:SecureTransport": "yes"}})]))
    with pytest.raises(ValueError):
        compile_session({"session": dict(session()["session"], role_arn="arn:aws:iam::abcdefghijkl:role/x")})
    with pytest.raises(ValueError):
        compile_session(session(max_duration=899))


def test_assumption_duration_and_identity():
    assumed = assume_role(compile_session(session()), request())
    assert assumed["state"] == "assumed" and assumed["stages"] == list(STAGES[:2])
    assert assumed["session_arn"] == ROLE + "/sess-1" and assumed["duration"] == 3600
    assert assume_role(compile_session(session()), request(duration=43200))["duration"] == 43200

    with pytest.raises(ValueError):
        assume_role(compile_session(session()), request(duration=3601, chained=True))
    with pytest.raises(ValueError):
        assume_role(compile_session(session()), request(duration=899))
    with pytest.raises(ValueError):
        assume_role(compile_session(session()), request(arn="arn:aws:iam::123456789012:role/Other"))
    with pytest.raises(ValueError):
        assume_role(compile_session(session()), request(name="bad/name"))
    with pytest.raises(ValueError):
        assume_role(compile_session(session(max_duration=1800)), request(duration=3600))


def test_conditions_compare_types_and_keys():
    eq = {"StringEquals": {"aws:PrincipalTag/team": "core"}}
    hit = evaluated(session(identity=[statement(conditions=eq)]), context(values={"aws:PrincipalTag/team": "core"}))
    miss = evaluated(session(identity=[statement(conditions=eq)]), context(values={"aws:PrincipalTag/team": "Core"}))
    assert hit["state"] == "allowed" and miss["state"] == "denied"

    like = {"StringLike": {"aws:PrincipalTag/repo": ["reports/*", "logs/*"]}}
    assert evaluated(session(identity=[statement(conditions=like)]), context(values={"aws:PrincipalTag/repo": "reports/q1"}))["state"] == "allowed"
    assert evaluated(session(identity=[statement(conditions=like)]), context(values={"aws:PrincipalTag/repo": "other/q1"}))["state"] == "denied"

    numeric = {"NumericLessThan": {"aws:MultiFactorAuthAge": 3600}}
    assert evaluated(session(identity=[statement(conditions=numeric)]), context(values={"aws:MultiFactorAuthAge": 600}))["state"] == "allowed"
    assert evaluated(session(identity=[statement(conditions=numeric)]), context(values={"aws:MultiFactorAuthAge": True}))["state"] == "denied"

    absent = {"Null": {"aws:TokenIssueTime": True}}
    assert evaluated(session(identity=[statement(conditions=absent)]), context())["state"] == "allowed"
    assert evaluated(session(identity=[statement(conditions={"Null": {"aws:TokenIssueTime": False}})]), context())["state"] == "denied"


def test_explicit_deny_and_policy_intersection():
    deny = statement(effect="Deny", actions=["s3:DeleteObject"], resources=["*"])
    assert run_authorization(session(active=[GET, deny]), request(), context(action="s3:DeleteObject"))["state"] == "denied"
    assert run_authorization(session(active=[GET]), request(), context(action="s3:PutObject"))["state"] == "denied"

    boundary = [statement(effect="Deny", actions=["s3:*"], resources=["*"])]
    assert run_authorization(session(boundary=boundary), request(), context())["state"] == "denied"
    assert run_authorization(session(boundary=[statement(actions=["s3:GetObject"])]), request(), context())["state"] == "allowed"

    scp = [statement(actions=["s3:GetObject"])]
    assert run_authorization(session(scp=scp), request(), context())["state"] == "allowed"
    scp_narrow = [statement(actions=["s3:PutObject"])]
    assert run_authorization(session(scp=scp_narrow), request(), context())["state"] == "denied"


def test_pipeline_rolls_back_and_is_repeatable():
    allowed = run_authorization(session(), request(), context())
    assert allowed["state"] == "allowed" and allowed["stages"] == list(STAGES)
    assert allowed["reason"] == "allow"
    assert run_authorization(session(), request(), context()) == allowed

    broken = session(identity=[])
    rejected = run_authorization(broken, request(), context())
    assert rejected["state"] == "rejected" and rejected["stage"] == "parse" and rejected["stages"] == ["parse"]
    assert run_authorization(session(), request(duration=899), context())["stage"] == "assume"
    assert run_authorization(session(), request(), {"action": "*"})["stage"] == "evaluate"

    mid = intersect_policies(assume_role(compile_session(session()), request()))
    assert decide(evaluate_context(mid, context()))["stages"] == list(STAGES)
    assert decide({"state": "assumed"}) == {"state": "assumed"}