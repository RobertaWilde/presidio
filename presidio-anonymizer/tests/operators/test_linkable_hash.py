import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from presidio_anonymizer import AnonymizerEngine, BatchAnonymizerEngine
from presidio_anonymizer.entities import (
    InvalidParamError,
    OperatorConfig,
    RecognizerResult,
)
from presidio_anonymizer.operators import (
    Hash,
    LinkableHash,
    OperatorsFactory,
    OperatorType,
)

KEY = b"0123456789abcdef0123456789abcdef"
PERSON_VALUE = "John Doe"
PERSON_TYPE = "PERSON"
KEYED_SHA_GOLDEN_TOKEN = "e880b8aa3767f3121524ce45f96d2ee0"
HMAC_GOLDEN_TOKEN = "258486e793bbceb1a2daa2385271f0a5"
DOMAIN_GOLDEN_TOKEN = "bfaeab300303a1b6"


def token_params(**overrides):
    params = {
        "key": KEY,
        "entity_type": PERSON_TYPE,
    }
    params.update(overrides)
    return params


def test_keyed_sha256_golden_vector_is_pinned():
    result = LinkableHash().operate(
        PERSON_VALUE,
        token_params(),
    )

    assert result == KEYED_SHA_GOLDEN_TOKEN
    assert LinkableHash.extract_token(result) == KEYED_SHA_GOLDEN_TOKEN


def test_hmac_sha256_golden_vector_is_pinned():
    result = LinkableHash().operate(
        PERSON_VALUE,
        token_params(algorithm="hmac-sha256"),
    )

    assert result == HMAC_GOLDEN_TOKEN
    standalone_result = LinkableHash.derive_token(
        KEY,
        PERSON_VALUE,
        entity_type=PERSON_TYPE,
        algorithm="hmac-sha256",
    )
    assert standalone_result == HMAC_GOLDEN_TOKEN


def test_standalone_derivation_matches_operator():
    operator_token = LinkableHash().operate(PERSON_VALUE, token_params())
    standalone_token = LinkableHash.derive_token(
        KEY,
        PERSON_VALUE,
        entity_type=PERSON_TYPE,
    )

    assert standalone_token == operator_token == KEYED_SHA_GOLDEN_TOKEN


def test_same_value_is_linkable_across_calls_and_batches():
    operator = LinkableHash()
    first_batch = [
        operator.operate("4111 1111 1111 1111", token_params(entity_type="CREDIT_CARD"))
        for _ in range(20)
    ]
    second_batch = [
        operator.operate("4111 1111 1111 1111", token_params(entity_type="CREDIT_CARD"))
        for _ in range(20)
    ]

    assert first_batch == second_batch
    assert len(set(first_batch)) == 1


def test_same_text_in_one_document_uses_one_join_token():
    engine = AnonymizerEngine()
    text = "John Doe met John Doe yesterday"
    results = [
        RecognizerResult(PERSON_TYPE, 0, 8, 0.9),
        RecognizerResult(PERSON_TYPE, 13, 21, 0.9),
    ]

    result = engine.anonymize(
        text=text,
        analyzer_results=results,
        operators={
            PERSON_TYPE: OperatorConfig("linkable_hash", {"key": KEY}),
        },
    ).text

    assert result == f"{KEYED_SHA_GOLDEN_TOKEN} met {KEYED_SHA_GOLDEN_TOKEN} yesterday"
    assert PERSON_VALUE not in result


def test_engine_integration_uses_injected_entity_type_and_registers_result():
    engine = AnonymizerEngine()
    result = engine.anonymize(
        text=PERSON_VALUE,
        analyzer_results=[RecognizerResult(PERSON_TYPE, 0, len(PERSON_VALUE), 0.9)],
        operators={
            PERSON_TYPE: OperatorConfig("linkable_hash", {"key": KEY}),
        },
    )

    assert result.text == KEYED_SHA_GOLDEN_TOKEN
    assert result.items[0].operator == "linkable_hash"
    assert result.items[0].entity_type == PERSON_TYPE
    assert result.items[0].text == KEYED_SHA_GOLDEN_TOKEN


def test_batch_engine_aligns_same_value_across_records():
    batch_engine = BatchAnonymizerEngine()
    texts = [
        "Call 13800138000 now",
        "Same number 13800138000 later",
    ]
    analyzer_results = [
        [RecognizerResult("PHONE_NUMBER", 5, 16, 0.9)],
        [RecognizerResult("PHONE_NUMBER", 12, 23, 0.9)],
    ]
    expected_token = LinkableHash.derive_token(
        KEY,
        "13800138000",
        entity_type="PHONE_NUMBER",
        domain="batch-demo",
    )

    outputs = batch_engine.anonymize_list(
        texts,
        analyzer_results,
        operators={
            "PHONE_NUMBER": OperatorConfig(
                "linkable_hash",
                {"key": KEY, "domain": "batch-demo"},
            )
        },
    )

    assert outputs == [
        f"Call {expected_token} now",
        f"Same number {expected_token} later",
    ]


def test_different_namespaces_produce_different_tokens():
    operator = LinkableHash()
    base = operator.operate(PERSON_VALUE, token_params())
    different_key = operator.operate(
        PERSON_VALUE,
        token_params(key=b"fedcba9876543210fedcba9876543210"),
    )
    different_domain = operator.operate(
        PERSON_VALUE,
        token_params(domain="customer-analytics"),
    )
    different_entity_type = operator.operate(
        PERSON_VALUE,
        token_params(entity_type="ADDRESS"),
    )
    different_value = operator.operate(
        "Jane Doe",
        token_params(),
    )
    different_algorithm = operator.operate(
        PERSON_VALUE,
        token_params(algorithm="hmac-sha256"),
    )

    assert (
        len(
            {
                base,
                different_key,
                different_domain,
                different_entity_type,
                different_value,
                different_algorithm,
            }
        )
        == 6
    )


def test_custom_domain_and_token_length_are_deterministic():
    result = LinkableHash().operate(
        "user-1@example.com",
        token_params(
            entity_type="EMAIL_ADDRESS",
            domain="analytics",
            token_length=16,
        ),
    )

    assert result == DOMAIN_GOLDEN_TOKEN
    assert LinkableHash.extract_token(result) == DOMAIN_GOLDEN_TOKEN


def test_optional_prefix_is_extractable_and_does_not_change_token():
    result = LinkableHash().operate(
        PERSON_VALUE,
        token_params(prefix="person"),
    )

    assert result == f"person:{KEYED_SHA_GOLDEN_TOKEN}"
    assert LinkableHash.extract_token(result) == KEYED_SHA_GOLDEN_TOKEN
    assert LinkableHash.extract_token("not-a-token") is None
    assert LinkableHash.extract_token(None) is None


def test_token_is_unkeyed_hash_and_plaintext_free():
    value = "13800138000"
    result = LinkableHash().operate(value, token_params(entity_type="PHONE_NUMBER"))

    assert value not in result
    assert len(result) == 32
    assert all(character in "0123456789abcdef" for character in result)


def test_linkable_hash_is_an_anonymizer_without_a_deanonymizer():
    factory = OperatorsFactory()

    assert "linkable_hash" in factory.get_anonymizers()
    assert "linkable_hash" not in factory.get_deanonymizers()
    operator = factory.create_operator_class("linkable_hash", OperatorType.Anonymize)
    assert operator.operator_name() == "linkable_hash"
    assert operator.operator_type() == OperatorType.Anonymize

    with pytest.raises(
        InvalidParamError, match="Invalid operator class 'linkable_hash'"
    ):
        factory.create_operator_class("linkable_hash", OperatorType.Deanonymize)


def test_key_from_environment_is_supported(monkeypatch):
    monkeypatch.setenv(
        LinkableHash.KEY_ENV_VAR,
        "abcdefghijklmnopqrstuvwxyz012345",
    )
    params = {"entity_type": PERSON_TYPE}

    result = LinkableHash().operate(PERSON_VALUE, params)
    default_params_result = LinkableHash().operate(PERSON_VALUE)

    assert len(result) == 32
    assert len(default_params_result) == 32
    LinkableHash().validate(params)
    LinkableHash().validate()


def test_missing_key_raises_actionable_error(monkeypatch):
    monkeypatch.delenv(LinkableHash.KEY_ENV_VAR, raising=False)

    with pytest.raises(InvalidParamError, match="key is required"):
        LinkableHash().validate({"entity_type": PERSON_TYPE})


@pytest.mark.parametrize(
    "bad_params, match",
    [
        ({"key": b"short"}, "at least 32 bytes"),
        ({"key": KEY, "algorithm": "unknown"}, "algorithm value unknown"),
        ({"key": KEY, "domain": "bad domain!"}, "Parameter domain must be"),
        ({"key": KEY, "token_length": 8}, "token_length value 8"),
        ({"key": KEY, "token_length": "32"}, "token_length value 32"),
        ({"key": KEY, "prefix": "bad prefix"}, "Parameter prefix must be"),
        ({"key": 12345}, "string or bytes"),
    ],
)
def test_invalid_parameters_raise(bad_params, match, monkeypatch):
    monkeypatch.delenv(LinkableHash.KEY_ENV_VAR, raising=False)
    bad_params.setdefault("entity_type", PERSON_TYPE)

    with pytest.raises(InvalidParamError, match=match):
        LinkableHash().validate(bad_params)


def test_concurrent_processing_is_complete_consistent_and_race_free():
    values = [f"customer-{index:06d}@example.com" for index in range(3000)]
    params = token_params(entity_type="EMAIL_ADDRESS")
    person_params = token_params()
    operator = LinkableHash()

    def tokenize(value):
        return operator.operate(value, params)

    with ThreadPoolExecutor(max_workers=16) as executor:
        first_round = list(executor.map(tokenize, values))
        second_round = list(executor.map(tokenize, values))
        repeated_same_value = list(
            executor.map(
                lambda _: operator.operate(PERSON_VALUE, person_params),
                range(1000),
            )
        )

    assert len(first_round) == len(values)
    assert len(set(first_round)) == len(values)
    assert first_round == second_round
    assert set(repeated_same_value) == {KEYED_SHA_GOLDEN_TOKEN}


def test_throughput_is_at_least_90_percent_of_existing_salted_hash_baseline():
    sample_count = 20_000
    samples = [f"customer-{index:06d}@example.com" for index in range(sample_count)]
    operator = LinkableHash()
    baseline_hash = Hash()
    linkable_params = token_params(entity_type="EMAIL_ADDRESS")
    baseline_params = {"hash_type": "sha256", "salt": KEY}
    rounds = 9

    def run_linkable():
        return [operator.operate(value, linkable_params) for value in samples]

    def run_baseline_hash():
        return [baseline_hash.operate(value, baseline_params) for value in samples]

    run_linkable()
    run_baseline_hash()

    linkable_rates = []
    baseline_rates = []
    for _ in range(rounds):
        started = time.perf_counter()
        run_linkable()
        linkable_rates.append(sample_count / (time.perf_counter() - started))

        started = time.perf_counter()
        run_baseline_hash()
        baseline_rates.append(sample_count / (time.perf_counter() - started))

    linkable_median = sorted(linkable_rates)[rounds // 2]
    baseline_median = sorted(baseline_rates)[rounds // 2]
    ratio = linkable_median / baseline_median

    assert ratio >= 0.9


def test_no_pii_value_is_logged(caplog):
    import logging

    with caplog.at_level(logging.DEBUG, logger="presidio-anonymizer"):
        LinkableHash().operate(PERSON_VALUE, token_params())

    assert PERSON_VALUE not in caplog.text
