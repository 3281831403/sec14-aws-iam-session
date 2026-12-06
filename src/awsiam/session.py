"""AWS STS session policies: assumption, intersection and authorization.

Pipeline (five ordered stages, each rejection stops the run at that stage and
discards every later piece of state):

    parse -> assume -> intersect -> evaluate -> decide

The enforced contract is the tightened clause version:

* One session document with exactly the ``session`` envelope key.
* The role resource name is a standard IAM role ARN whose account is exactly
  twelve digits and whose path-plus-name remainder is at most 64 characters
  drawn from the IAM allowed alphabet.
* ``max_duration`` is an integer in [900, 43200]; a request duration must not
  exceed the document budget and a chained session is capped at 3600 seconds.
* The identity and session policy sets are mandatory (1..6 statements each);
  the permission boundary and SCP sets may be empty.
* Statements carry Allow/Deny effects, 1..8 ``service:Action`` patterns and
  1..4 resources (either ``*`` or an ``arn:`` prefixed pattern).  In patterns
  ``?`` matches exactly one character and ``*`` is allowed only as the final
  character.
* Conditions hold 0..4 operators, each with 1..4 keys and each key with at
  most four values.  String comparisons are case sensitive; StringLike/ArnLike
  and resource patterns use the wildcard grammar; numeric comparisons accept
  integers only (booleans are not integers); Bool/Null values must be boolean
  literals.  A missing key makes every condition fail except ``Null`` checks.
* Decision: an explicit Deny in any of the four sets wins immediately.  With
  no deny, identity and session must both allow; a non-empty SCP must also
  explicitly allow; the boundary only ever contributes denials.
* Results are deterministic: repeated evaluation of one context is identical
  and object-key/statement ordering cannot change the conclusion.
"""

from __future__ import annotations

import re

ERROR = "invalid session policy"

STAGES = ("parse", "assume", "intersect", "evaluate", "decide")
EFFECTS = ("Allow", "Deny")
OPS = (
    "StringEquals",
    "StringNotEquals",
    "StringLike",
    "ArnLike",
    "NumericLessThan",
    "NumericGreaterThan",
    "Bool",
    "Null",
)
STRING_EQUALS_OPS = ("StringEquals", "StringNotEquals")
STRING_LIKE_OPS = ("StringLike", "ArnLike")
NUMERIC_OPS = ("NumericLessThan", "NumericGreaterThan")
SETS = ("identity", "session", "boundary", "scp")

MAX_STATEMENTS = 6
MIN_STATEMENTS = 1
MAX_ACTIONS = 8
MAX_RESOURCES = 4
MAX_CONDITIONS = 4
MAX_KEYS = 4
MAX_VALUES = 4
MAX_DURATION = 43200
MIN_DURATION = 900
CHAIN_DURATION = 3600
MAX_NAME_LEN = 64
MAX_TEXT_LEN = 256
MAX_CONDITION_TEXT = 128
MAX_CONTEXT_KEYS = 16

# Standard IAM role ARN: arn:aws:iam::<12 digits>:role/<path and name>.
# The path-plus-name remainder shares the IAM role alphabet; its total length
# (separators included) is bounded by 64.
ROLE_ARN = re.compile(r"^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/\-]{1,64}$")
# Policy action pattern: lowercase service, colon, then an action name built
# from letters/digits/question-marks with an optional single trailing '*', or
# a bare '*' after the colon.
ACTION = re.compile(r"^[a-z0-9-]+:(?:[A-Za-z0-9?]+\*?|\*)$")
# Condition key vocabulary (AWS-style namespace with ':' and '/').
KEY = re.compile(r"^[A-Za-z0-9:/.$_-]{1,64}$")
# Role session name alphabet (no path separators).
NAME = re.compile(r"^[A-Za-z0-9+=,.@_-]{1,64}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= limit:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _int(value, low, high):
    # bool is a subclass of int in Python but is not an integer duration.
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _scalar(value):
    """A context/condition scalar: boolean, integer or bounded ASCII string."""
    if isinstance(value, bool):
        return True
    if isinstance(value, int):
        return True
    return isinstance(value, str) and value.isascii() and 1 <= len(value) <= MAX_CONDITION_TEXT


def _var(value):
    if isinstance(value, list):
        return 1 <= len(value) <= MAX_VALUES and all(_scalar(item) for item in value)
    return _scalar(value)


def _validate_wildcard_pattern(pattern):
    """Enforce the shared pattern grammar.

    ``?`` may appear anywhere and matches exactly one character; ``*`` may
    appear at most once and only as the final character.  ASCII and length are
    checked by the caller via ``_text``.
    """
    star = pattern.find("*")
    if star != -1 and star != len(pattern) - 1:
        _fail()
    return pattern


def _compile_condition_value(op, value):
    """Validate one condition key's expected value for its operator family."""
    if op in ("Bool", "Null"):
        # Boolean / null tests accept a single boolean literal only.
        if not isinstance(value, bool):
            _fail()
        return value

    if isinstance(value, list):
        if not 1 <= len(value) <= MAX_VALUES:
            _fail()
        if op in NUMERIC_OPS:
            for item in value:
                if not isinstance(item, int) or isinstance(item, bool):
                    _fail()
        elif op in STRING_LIKE_OPS:
            for item in value:
                _text(item, MAX_CONDITION_TEXT)
                _validate_wildcard_pattern(item)
        else:  # StringEquals / StringNotEquals: literal strings
            for item in value:
                _text(item, MAX_CONDITION_TEXT)
        return list(value)

    if op in NUMERIC_OPS:
        if not isinstance(value, int) or isinstance(value, bool):
            _fail()
    elif op in STRING_LIKE_OPS:
        _text(value, MAX_CONDITION_TEXT)
        _validate_wildcard_pattern(value)
    else:
        _text(value, MAX_CONDITION_TEXT)
    return value


def _compile_condition(raw):
    if not isinstance(raw, dict) or len(raw) > MAX_CONDITIONS:
        _fail()
    out = {}
    for op, keys in raw.items():
        if op not in OPS:
            _fail()
        if not isinstance(keys, dict) or not 1 <= len(keys) <= MAX_KEYS:
            _fail()
        clean = {}
        for key, value in keys.items():
            _text(key, MAX_NAME_LEN)
            if KEY.match(key) is None or not _var(value):
                _fail()
            clean[key] = _compile_condition_value(op, value)
        out[op] = clean
    return out


def _compile_statement(raw):
    _mapping(raw, ("effect", "actions", "resources", "conditions"))
    if raw["effect"] not in EFFECTS:
        _fail()

    actions = []
    for item in _items(raw["actions"], 1, MAX_ACTIONS):
        text = _text(item, MAX_NAME_LEN)
        if ACTION.match(text) is None or text.count("*") > 1:
            _fail()
        actions.append(text)

    resources = []
    for item in _items(raw["resources"], 1, MAX_RESOURCES):
        text = _text(item, MAX_TEXT_LEN)
        if text != "*":
            if not text.startswith("arn:"):
                _fail()
            _validate_wildcard_pattern(text)
        resources.append(text)

    return {
        "effect": raw["effect"],
        "actions": actions,
        "resources": resources,
        "conditions": _compile_condition(raw["conditions"]),
    }


def _compile_set(raw, low=0):
    return [_compile_statement(item) for item in _items(raw, low, MAX_STATEMENTS)]


def profile():
    """Report session vocabulary and budget boundaries."""
    return {
        "stages": list(STAGES),
        "effects": list(EFFECTS),
        "ops": list(OPS),
        "sets": list(SETS),
        "duration": [MIN_DURATION, MAX_DURATION],
        "chain_duration": CHAIN_DURATION,
        "max_statements": MAX_STATEMENTS,
        "max_actions": MAX_ACTIONS,
        "max_resources": MAX_RESOURCES,
        "max_conditions": MAX_CONDITIONS,
        "max_values": MAX_VALUES,
    }


def compile_session(document):
    """Validate one session document and compile every policy set."""
    if not isinstance(document, dict) or set(document) != {"session"}:
        _fail()
    raw = _mapping(
        document["session"],
        ("role_arn", "max_duration", "identity", "session", "boundary", "scp"),
    )

    role_arn = _text(raw["role_arn"], MAX_TEXT_LEN)
    if ROLE_ARN.match(role_arn) is None:
        _fail()

    max_duration = _int(raw["max_duration"], MIN_DURATION, MAX_DURATION)

    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "role_arn": role_arn,
        "max_duration": max_duration,
        "identity": _compile_set(raw["identity"], MIN_STATEMENTS),
        "session": _compile_set(raw["session"], MIN_STATEMENTS),
        "boundary": _compile_set(raw["boundary"], 0),
        "scp": _compile_set(raw["scp"], 0),
    }


def assume_role(parsed, request):
    """Assume the configured role and bind the session identity.

    This is the substitution stage: the request must name the exact role from
    the document, its duration must fit both the document budget and the
    chained-session ceiling, and the session name must obey the name grammar.
    """
    if parsed.get("state") != "parsed":
        return parsed

    raw = _mapping(request, ("role_arn", "duration", "chained", "session_name"))

    if not isinstance(raw["chained"], bool):
        _fail()

    request_arn = _text(raw["role_arn"], MAX_TEXT_LEN)
    if ROLE_ARN.match(request_arn) is None or request_arn != parsed["role_arn"]:
        _fail()

    duration = _int(raw["duration"], MIN_DURATION, MAX_DURATION)
    if duration > parsed["max_duration"]:
        _fail()
    if raw["chained"] and duration > CHAIN_DURATION:
        _fail()

    name = _text(raw["session_name"], MAX_NAME_LEN)
    if NAME.match(name) is None:
        _fail()

    return {
        "state": "assumed",
        "stage": "assume",
        "stages": list(STAGES[:2]),
        "role_arn": parsed["role_arn"],
        "max_duration": parsed["max_duration"],
        "identity": parsed["identity"],
        "session": parsed["session"],
        "boundary": parsed["boundary"],
        "scp": parsed["scp"],
        "session_arn": f"{parsed['role_arn']}/{name}",
        "duration": duration,
        "chained": raw["chained"],
    }


def intersect_policies(assumed):
    """Freeze the effective policy sets that must all agree."""
    if assumed.get("state") != "assumed":
        return assumed
    if not assumed["session"] or not assumed["identity"]:
        _fail()
    state = dict(assumed)
    state["state"] = "intersected"
    state["stage"] = "intersect"
    state["stages"] = list(STAGES[:3])
    state["sets"] = {
        "identity": assumed["identity"],
        "session": assumed["session"],
        "boundary": assumed["boundary"],
        "scp": assumed["scp"],
    }
    return state


def _glob(pattern, value):
    """Case-sensitive wildcard match.

    ``?`` consumes exactly one character; ``*`` consumes any (possibly empty)
    span.  The compiler only admits trailing ``*`` patterns, but the matcher is
    a full glob so evaluation stays well-defined for every compiled pattern.
    """
    pi = vi = 0
    star_pi = star_vi = -1
    while vi < len(value):
        if pi < len(pattern) and pattern[pi] == "*":
            star_pi, star_vi = pi, vi
            pi += 1
        elif pi < len(pattern) and (pattern[pi] == "?" or pattern[pi] == value[vi]):
            pi += 1
            vi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            vi = star_vi + 1
            star_vi += 1
        else:
            return False
    while pi < len(pattern) and pattern[pi] == "*":
        pi += 1
    return pi == len(pattern)


def _action_match(pattern, action):
    return _glob(pattern, action)


def _string_like(pattern, value):
    if not isinstance(value, str) or not isinstance(pattern, str):
        return False
    return _glob(pattern, value)


def _condition_match(op, key, expected, values):
    present = key in values
    actual = values.get(key)

    if op == "Null":
        # Null: true asks for a missing/null key, false requires it present.
        return (not present) if expected is True else present

    # Every other operator fails outright when the key is absent.
    if not present:
        return False

    if op in STRING_EQUALS_OPS:
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        equal = actual == expected  # string comparisons are case sensitive
        return equal if op == "StringEquals" else not equal

    if op in STRING_LIKE_OPS:
        if isinstance(actual, list):
            return any(_string_like(expected, item) for item in actual)
        return _string_like(expected, actual)

    if op in NUMERIC_OPS:
        # Booleans are not integers for numeric comparison purposes.
        if isinstance(actual, bool) or not isinstance(actual, int):
            return False
        if isinstance(expected, bool) or not isinstance(expected, int):
            return False
        if op == "NumericLessThan":
            return actual < expected
        return actual > expected

    if op == "Bool":
        return isinstance(actual, bool) and isinstance(expected, bool) and actual == expected

    return False


def _statement_match(statement, context):
    if not any(_action_match(pattern, context["action"]) for pattern in statement["actions"]):
        return False
    if not any(_glob(pattern, context["resource"]) for pattern in statement["resources"]):
        return False
    for op, keys in statement["conditions"].items():
        for key in keys:
            expected = keys[key]
            if isinstance(expected, list):
                # Multiple expected values are alternatives (any match).
                if not any(_condition_match(op, key, item, context["values"]) for item in expected):
                    return False
            elif not _condition_match(op, key, expected, context["values"]):
                return False
    return True


def _evaluate_set(statements, context):
    allow = False
    deny = False
    for statement in statements:
        if not _statement_match(statement, context):
            continue
        if statement["effect"] == "Deny":
            deny = True
        else:
            allow = True
    return allow, deny


def _context(raw):
    _mapping(raw, ("action", "resource", "values"))
    action = _text(raw["action"], MAX_NAME_LEN)
    if ACTION.match(action) is None or "*" in action:
        _fail()
    resource = _text(raw["resource"], MAX_TEXT_LEN)

    values = raw["values"]
    if not isinstance(values, dict) or len(values) > MAX_CONTEXT_KEYS:
        _fail()
    clean_values = {}
    for key, value in values.items():
        _text(key, MAX_NAME_LEN)
        if not _scalar(value) and not (
            isinstance(value, list) and all(_scalar(item) for item in value)
        ):
            _fail()
        clean_values[key] = value
    return {"action": action, "resource": resource, "values": clean_values}


def evaluate_context(intersected, context):
    """Evaluate every frozen policy set against one request context."""
    if intersected.get("state") != "intersected":
        return intersected
    ctx = _context(context)
    results = {}
    for name in SETS:
        allow, deny = _evaluate_set(intersected["sets"][name], ctx)
        results[name] = {"allow": allow, "deny": deny}
    state = dict(intersected)
    state["state"] = "evaluated"
    state["stage"] = "evaluate"
    state["stages"] = list(STAGES[:4])
    state["results"] = results
    state["context"] = ctx
    return state


def decide(evaluated):
    """Combine the four sets: deny-first, then the allow intersection.

    Explicit denies from any of the four sets win unconditionally.  Otherwise
    identity and session must both allow; a non-empty SCP must explicitly
    allow; the permission boundary never grants, it can only deny.
    """
    if evaluated.get("state") != "evaluated":
        return evaluated

    results = evaluated["results"]
    denying_sets = [name for name in SETS if results[name]["deny"]]
    if denying_sets:
        allowed = False
        reason = "explicit_deny:" + denying_sets[0]
    else:
        allowed = results["identity"]["allow"] and results["session"]["allow"]
        scp_statements = evaluated.get("sets", {}).get("scp", [])
        if scp_statements:
            allowed = allowed and results["scp"]["allow"]
        reason = "allow" if allowed else "implicit_deny"

    state = dict(evaluated)
    state["state"] = "allowed" if allowed else "denied"
    state["stage"] = "decide"
    state["stages"] = list(STAGES)
    state["allowed"] = allowed
    state["reason"] = reason
    return state


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def run_authorization(document, request, context):
    """Drive parse, assume, intersect, evaluate and decide for one call."""
    try:
        parsed = compile_session(document)
    except ValueError:
        return _rejected("parse", "malformed_session")
    try:
        assumed = assume_role(parsed, request)
    except ValueError:
        return _rejected("assume", "malformed_assumption")
    try:
        intersected = intersect_policies(assumed)
    except ValueError:
        return _rejected("intersect", "empty_intersection")
    try:
        evaluated = evaluate_context(intersected, context)
    except ValueError:
        return _rejected("evaluate", "malformed_context")
    return decide(evaluated)
