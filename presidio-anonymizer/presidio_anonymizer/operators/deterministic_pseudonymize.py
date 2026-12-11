"""Deterministic, rule-version-aware pseudonymization operator.

This operator is an explicit opt-in for pipelines that need referential
integrity across data batches and across rule upgrades. It is stateless:
the same (key, entity type, value, rule version) tuple always yields the
same output, so no mapping table has to be stored or shared between
workers, batches or processes.
"""

import hmac
import os
import re
from hashlib import sha256
from typing import Dict, Final, Optional

from presidio_anonymizer.entities import InvalidParamError
from presidio_anonymizer.operators import Operator, OperatorType
from presidio_anonymizer.services.validators import (
    validate_parameter,
    validate_parameter_in_range,
)


class DeterministicPseudonymize(Operator):
    """Replace PII with a stable pseudonym derived via keyed HMAC.

    The output is composed of a rule-version tag and a *stable token*:

        ``<prefix>-<rule_version>-<stable_token>``

    The stable token is ``HMAC-SHA256(key, entity_type + value)`` truncated
    to a configurable length. It deliberately excludes ``rule_version``, so
    the same entity keeps the same stable token under every rule version and
    can be joined across batches anonymized with different rules. The
    version tag records which rule set produced the output; rolling the
    configuration back to an older ``rule_version`` makes new outputs carry
    the old tag again while the stable token stays identical.

    Deterministic, keyed pseudonyms are vulnerable to dictionary attacks if
    the key space of the underlying values is small. Use a long, random
    secret key, rotate it only when the historical data is re-anonymized,
    and keep the key in a secret manager rather than in source control.
    """

    KEY: Final = "key"
    RULE_VERSION: Final = "rule_version"
    TOKEN_LENGTH: Final = "token_length"
    PREFIX: Final = "prefix"
    ENTITY_TYPE: Final = "entity_type"
    KEY_ENV_VAR: Final = "PRESIDIO_PSEUDONYMIZE_KEY"

    MIN_KEY_BYTES: Final = 16
    MIN_TOKEN_LENGTH: Final = 8
    MAX_TOKEN_LENGTH: Final = 64
    DEFAULT_TOKEN_LENGTH: Final = 16
    DEFAULT_PREFIX: Final = "pseudo"
    VERSION_PATTERN: Final = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
    PREFIX_PATTERN: Final = re.compile(r"^[A-Za-z0-9._-]{1,16}$")

    def operate(self, text: str = None, params: Dict = None) -> str:
        """Return the deterministic pseudonym for ``text``.

        :param text: The detected PII value to pseudonymize.
        :param params: Operator parameters:
            - key: Secret key (str/bytes, at least 16 bytes). Falls back to
              the ``PRESIDIO_PSEUDONYMIZE_KEY`` environment variable.
            - rule_version: Tag identifying the active anonymization rule
              set (1-32 chars, letters/digits/``._-``).
            - token_length: Optional hex length of the stable token
              (8-64, default 16).
            - prefix: Optional output prefix (1-16 chars, default
              ``pseudo``).
            - entity_type: Injected by the engine for the current entity.
        :return: The version-tagged pseudonym string.
        """
        key = self._resolve_key(params)
        rule_version = params[self.RULE_VERSION]
        token_length = params.get(self.TOKEN_LENGTH, self.DEFAULT_TOKEN_LENGTH)
        prefix = params.get(self.PREFIX, self.DEFAULT_PREFIX)
        entity_type = params.get(self.ENTITY_TYPE, "")

        stable_token = self._stable_token(key, entity_type, text or "", token_length)
        return f"{prefix}-{rule_version}-{stable_token}"

    def validate(self, params: Dict = None) -> None:
        """Validate operator parameters and raise InvalidParamError otherwise."""
        if params is None:
            params = {}

        key = self._resolve_key(params)
        if len(self._as_bytes(key)) < self.MIN_KEY_BYTES:
            raise InvalidParamError(
                f"Parameter {self.KEY} must be at least {self.MIN_KEY_BYTES} "
                "bytes (128 bits). Provide a long random key or set the "
                f"{self.KEY_ENV_VAR} environment variable."
            )

        rule_version = params.get(self.RULE_VERSION)
        validate_parameter(rule_version, self.RULE_VERSION, str)
        if not self.VERSION_PATTERN.match(rule_version):
            raise InvalidParamError(
                f"Parameter {self.RULE_VERSION} must be 1-32 characters of "
                "letters, digits or '._-'."
            )

        token_length = params.get(self.TOKEN_LENGTH, self.DEFAULT_TOKEN_LENGTH)
        validate_parameter_in_range(
            range(self.MIN_TOKEN_LENGTH, self.MAX_TOKEN_LENGTH + 1),
            token_length,
            self.TOKEN_LENGTH,
            int,
        )

        prefix = params.get(self.PREFIX, self.DEFAULT_PREFIX)
        validate_parameter(prefix, self.PREFIX, str)
        if not self.PREFIX_PATTERN.match(prefix):
            raise InvalidParamError(
                f"Parameter {self.PREFIX} must be 1-16 characters of "
                "letters, digits or '._-'."
            )

    def operator_name(self) -> str:
        """Return operator name."""
        return "deterministic_pseudonymize"

    def operator_type(self) -> OperatorType:
        """Return operator type."""
        return OperatorType.Anonymize

    @classmethod
    def extract_stable_token(cls, pseudonym: str) -> Optional[str]:
        """Extract the rule-version-independent stable token from a pseudonym.

        The stable token is the join key that aligns entities anonymized
        under different rule versions. Returns ``None`` when the string does
        not match the ``<prefix>-<rule_version>-<token>`` shape.

        :param pseudonym: A pseudonym produced by this operator.
        :return: The stable token suffix, or ``None``.
        """
        if not isinstance(pseudonym, str):
            return None
        match = re.match(
            r"^[A-Za-z0-9._-]{1,16}-[A-Za-z0-9._-]{1,32}-([0-9a-f]{8,64})$",
            pseudonym,
        )
        return match.group(1) if match else None

    @classmethod
    def _stable_token(
        cls, key: bytes, entity_type: str, value: str, token_length: int
    ) -> str:
        message = entity_type.encode("utf-8") + b"\x1f" + value.encode("utf-8")
        digest = hmac.new(key, message, sha256).hexdigest()
        return digest[:token_length]

    def _resolve_key(self, params: Dict) -> bytes:
        key = params.get(self.KEY) or os.getenv(self.KEY_ENV_VAR)
        if not key:
            raise InvalidParamError(
                f"Parameter {self.KEY} is required for "
                f"{self.operator_name()}. Provide it explicitly or set the "
                f"{self.KEY_ENV_VAR} environment variable."
            )
        return self._as_bytes(key)

    @staticmethod
    def _as_bytes(key) -> bytes:
        if isinstance(key, str):
            return key.encode("utf-8")
        if isinstance(key, bytes):
            return key
        raise InvalidParamError(
            "Parameter key must be a string or bytes value."
        )
