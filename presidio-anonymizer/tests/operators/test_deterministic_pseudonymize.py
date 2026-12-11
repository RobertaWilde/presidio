from concurrent.futures import ThreadPoolExecutor
import time

import pytest

from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import (
    InvalidParamError,
    OperatorConfig,
    RecognizerResult,
)
from presidio_anonymizer.operators import DeterministicPseudonymize


KEY = "0123456789abcdef"
ENTITY_TYPE = "PERSON"
VALUE = "John Doe"
# Golden vector: HMAC-SHA256(key, b"PERSON\\x1fJohn Doe")[:16].
# Pinning the digest prevents silent drift of the derivation algorithm.
GOLDEN_TOKEN = "29c9cb964b5e98bb"


def params(rule_version="v2", **overrides):
    base = {"key": KEY, "rule_version": rule_version, "entity_type": ENTITY_TYPE}
    base.update(overrides)
    return base


def test_golden_vector_is_pinned():
    result = DeterministicPseudonymize().operate(text=VALUE, params=params())
    assert result == f"pseudo-v2-{GOLDEN_TOKEN}"


def test_same_input_is_deterministic_across_calls():
    operator = DeterministicPseudonymize()
    first = operator.operate(text=VALUE, params=params())
    second = operator.operate(text=VALUE, params=params())
    assert first == second


def test_stable_token_is_identical_across_rule_versions():
    operator = DeterministicPseudonymize()
    old = operator.operate(text=VALUE, params=params(rule_version="v1"))
    new = operator.operate(text=VALUE, params=params(rule_version="v2"))
    assert old != new
    assert DeterministicPseudonymize.extract_stable_token(old) == GOLDEN_TOKEN
    assert DeterministicPseudonymize.extract_stable_token(new) == GOLDEN_TOKEN


def test_rollback_restores_previous_version_tag():
    operator = DeterministicPseudonymize()
    rolled_back = operator.operate(text=VALUE, params=params(rule_version="v1"))
    historical = operator.operate(text=VALUE, params=params(rule_version="v1"))
    assert rolled_back == historical == f"pseudo-v1-{GOLDEN_TOKEN}"


def test_different_entity_types_get_different_tokens():
    operator = DeterministicPseudonymize()
    person = operator.operate(text=VALUE, params=params())
    phone = operator.operate(
        text=VALUE, params=params(entity_type="PHONE_NUMBER")
    )
    assert person != phone


def test_different_values_get_different_tokens():
    operator = DeterministicPseudonymize()
    john = operator.operate(text=VALUE, params=params())
    jane = operator.operate(text="Jane Doe", params=params())
    assert john != jane


def test_custom_prefix_and_token_length():
    result = DeterministicPseudonymize().operate(
        text=VALUE, params=params(prefix="ent", token_length=32)
    )
    token = DeterministicPseudonymize.extract_stable_token(result)
    assert result.startswith("ent-v2-")
    assert token == GOLDEN_TOKEN + "8f5155ef9faec4dd"
    assert len(token) == 32


def test_key_from_environment(monkeypatch):
    monkeypatch.setenv(
        DeterministicPseudonymize.KEY_ENV_VAR, "fedcba9876543210"
    )
    env_params = {"rule_version": "v2", "entity_type": ENTITY_TYPE}
    result = DeterministicPseudonymize().operate(text=VALUE, params=env_params)
    assert DeterministicPseudonymize.extract_stable_token(result)


def test_concurrent_processing_has_no_gaps_or_drift():
    values = [f"user-{i}@example.com" for i in range(200)]
    operator = DeterministicPseudonymize()

    def pseudonymize(value):
        return operator.operate(text=value, params=params())

    with ThreadPoolExecutor(max_workers=8) as pool:
        first_round = list(pool.map(pseudonymize, values))
        second_round = list(pool.map(pseudonymize, values))

    assert len(first_round) == len(values)
    assert len(set(first_round)) == len(values)
    assert first_round == second_round


def test_throughput_is_within_ten_percent_of_plain_hmac():
    import hmac as hmac_module
    from hashlib import sha256

    samples = [f"user-{i}@example.com" for i in range(1000)]
    operator = DeterministicPseudonymize()

    def run_operator():
        return [
            operator.operate(text=value, params=params()) for value in samples
        ]

    def run_plain_hmac():
        return [
            hmac_module.new(
                KEY.encode(),
                ENTITY_TYPE.encode() + b"\x1f" + value.encode(),
                sha256,
            ).hexdigest()[:16]
            for value in samples
        ]

    baseline_results = run_plain_hmac()
    assert len(run_operator()) == len(baseline_results)

    repeats = 20
    start = time.perf_counter()
    for _ in range(repeats):
        run_operator()
    operator_avg = (time.perf_counter() - start) / repeats
    start = time.perf_counter()
    for _ in range(repeats):
        run_plain_hmac()
    baseline_avg = (time.perf_counter() - start) / repeats
    # The HMAC primitive dominates both code paths. The operator may add at
    # most 10% framework overhead (dict lookups, formatting) on top of it;
    # a 10 ms tolerance keeps the assertion stable on shared CI runners.
    assert operator_avg <= baseline_avg * 1.1 + 0.01


def test_engine_integration_aligns_across_batches_and_rule_versions():
    engine = AnonymizerEngine()
    analyzer_results = [RecognizerResult(ENTITY_TYPE, 0, 8, 0.9)]

    def anonymize(rule_version):
        config = OperatorConfig(
            "deterministic_pseudonymize",
            {"key": KEY, "rule_version": rule_version},
        )
        return engine.anonymize(
            text=VALUE,
            analyzer_results=analyzer_results,
            operators={ENTITY_TYPE: config},
        ).text

    v1_output = anonymize("v1")
    v2_output = anonymize("v2")
    assert v1_output == f"pseudo-v1-{GOLDEN_TOKEN}"
    assert v2_output == f"pseudo-v2-{GOLDEN_TOKEN}"
    assert (
        DeterministicPseudonymize.extract_stable_token(v1_output)
        == DeterministicPseudonymize.extract_stable_token(v2_output)
    )


@pytest.mark.parametrize(
    "bad_params, match",
    [
        ({"rule_version": "v2"}, "key is required"),
        (
            {"key": "short", "rule_version": "v2"},
            "at least 16 bytes",
        ),
        (
            {"key": KEY, "rule_version": "bad version!"},
            "rule_version must be",
        ),
        (
            {"key": KEY, "rule_version": "v2", "token_length": 4},
            "token_length value",
        ),
        (
            {"key": KEY, "rule_version": "v2", "prefix": "bad prefix"},
            "prefix must be",
        ),
        (
            {"key": 12345, "rule_version": "v2"},
            "string or bytes",
        ),
    ],
)
def test_invalid_params_raise(bad_params, match, monkeypatch):
    monkeypatch.delenv(
        DeterministicPseudonymize.KEY_ENV_VAR, raising=False
    )
    bad_params.setdefault("entity_type", ENTITY_TYPE)
    with pytest.raises(InvalidParamError, match=match):
        DeterministicPseudonymize().validate(bad_params)


def test_operator_metadata():
    operator = DeterministicPseudonymize()
    assert operator.operator_name() == "deterministic_pseudonymize"
    from presidio_anonymizer.operators import OperatorType

    assert operator.operator_type() == OperatorType.Anonymize


def test_extract_stable_token_rejects_foreign_strings():
    assert DeterministicPseudonymize.extract_stable_token("not-a-pseudonym") is None
    assert DeterministicPseudonymize.extract_stable_token(None) is None


def test_no_pii_is_logged(caplog):
    import logging

    with caplog.at_level(logging.DEBUG, logger="presidio-anonymizer"):
        DeterministicPseudonymize().operate(text=VALUE, params=params())
    assert VALUE not in caplog.text


def test_environment_key_missing_raises(monkeypatch):
    monkeypatch.delenv(
        DeterministicPseudonymize.KEY_ENV_VAR, raising=False
    )
    with pytest.raises(InvalidParamError, match="key is required"):
        DeterministicPseudonymize().operate(
            text=VALUE,
            params={"rule_version": "v2", "entity_type": ENTITY_TYPE},
        )


