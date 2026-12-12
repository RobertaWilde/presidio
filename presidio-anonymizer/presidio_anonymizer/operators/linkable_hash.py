"""Deterministic, keyed correlation tokens for irreversible anonymization.

The ``linkable_hash`` operator is an explicit opt-in for pipelines that need
to join records after anonymization. It is a stateless pure function: the same
secret key, domain, entity type and value always produce the same token. No
mapping table, cache or worker-local state is required, so batches, processes
and threads can derive identical tokens without coordination.

The default derivation is a domain-separated keyed SHA-256 token:
``SHA-256(protocol | domain | entity_type | value || key)``. The secret suffix
keeps rainbow-table and unkeyed dictionary attacks infeasible while matching
the throughput class of Presidio's existing salted ``hash`` operator. An
``hmac-sha256`` option is provided for deployments whose policy requires the
standard HMAC construction; it is intentionally slower. Neither mode has a
corresponding deanonymizer: the token cannot be reversed to the PII value
without the secret key, and even the key only permits guessing values from a
known dictionary rather than decoding the token.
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


class LinkableHash(Operator):
    """Replace PII with a stable, keyed, irreversible correlation token."""

    KEY: Final = "key"
    ALGORITHM: Final = "algorithm"
    DOMAIN: Final = "domain"
    TOKEN_LENGTH: Final = "token_length"
    PREFIX: Final = "prefix"
    ENTITY_TYPE: Final = "entity_type"
    KEY_ENV_VAR: Final = "PRESIDIO_LINKABLE_HASH_KEY"

    KEYED_SHA256: Final = "keyed-sha256"
    HMAC_SHA256: Final = "hmac-sha256"
    SUPPORTED_ALGORITHMS: Final = (KEYED_SHA256, HMAC_SHA256)

    PROTOCOL: Final = "presidio.linkable_hash/v1"
    DEFAULT_ALGORITHM: Final = KEYED_SHA256
    DEFAULT_DOMAIN: Final = "default"
    DEFAULT_TOKEN_LENGTH: Final = 32
    MIN_TOKEN_LENGTH: Final = 16
    MAX_TOKEN_LENGTH: Final = 64
    MIN_KEY_BYTES: Final = 32

    DOMAIN_PATTERN: Final = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
    PREFIX_PATTERN: Final = re.compile(r"^[A-Za-z0-9._-]{1,16}$")
    TOKEN_PATTERN: Final = re.compile(r"^[0-9a-f]{16,64}$")

    def operate(self, text: str = None, params: Dict = None) -> str:
        """Return the stable correlation token for ``text``.

        :param text: The detected PII value to tokenize.
        :param params: Operator parameters:
            - key: Secret key as ``str`` or ``bytes``. At least 32 bytes.
              Falls back to ``PRESIDIO_LINKABLE_HASH_KEY``.
            - algorithm: ``keyed-sha256`` (default) or ``hmac-sha256``.
            - domain: Optional purpose/dataset namespace, 1-64 characters from
              letters, digits and ``._:-``. Same domain and key are required to
              join tokens produced by different batches.
            - token_length: Number of lowercase hex characters to retain,
              16-64 (default 32, i.e. 128 bits).
            - prefix: Optional short output prefix, separated from the token by
              ``:``.
            - entity_type: Entity type injected by ``AnonymizerEngine`` for
              domain separation.
        :return: A deterministic hex token, optionally prefixed.
        """
        if params is None:
            params = {}

        key = self._resolve_key(params)
        algorithm = params.get(self.ALGORITHM, self.DEFAULT_ALGORITHM)
        domain = params.get(self.DOMAIN, self.DEFAULT_DOMAIN)
        token_length = params.get(self.TOKEN_LENGTH, self.DEFAULT_TOKEN_LENGTH)
        prefix = params.get(self.PREFIX, "")
        entity_type = params.get(self.ENTITY_TYPE, "")

        message = (
            f"{self.PROTOCOL}\x1f{domain}\x1f{entity_type}\x1f{text or ''}"
        ).encode("utf-8")
        if algorithm == self.HMAC_SHA256:
            token = hmac.new(key, message, sha256).hexdigest()[:token_length]
        else:
            token = sha256(message + key).hexdigest()[:token_length]

        if prefix:
            return f"{prefix}:{token}"
        return token

    def validate(self, params: Dict = None) -> None:
        """Validate all operator parameters before processing an entity."""
        if params is None:
            params = {}

        key = self._resolve_key(params)
        algorithm = params.get(self.ALGORITHM, self.DEFAULT_ALGORITHM)
        validate_parameter_in_range(
            list(self.SUPPORTED_ALGORITHMS),
            algorithm,
            self.ALGORITHM,
            str,
        )
        self._validate_key_length(key)

        domain = params.get(self.DOMAIN, self.DEFAULT_DOMAIN)
        validate_parameter(domain, self.DOMAIN, str)
        if not self.DOMAIN_PATTERN.fullmatch(domain):
            raise InvalidParamError(
                f"Parameter {self.DOMAIN} must be 1-64 characters of letters, "
                "digits or '._:-'."
            )

        token_length = params.get(self.TOKEN_LENGTH, self.DEFAULT_TOKEN_LENGTH)
        validate_parameter_in_range(
            range(self.MIN_TOKEN_LENGTH, self.MAX_TOKEN_LENGTH + 1),
            token_length,
            self.TOKEN_LENGTH,
            int,
        )

        prefix = params.get(self.PREFIX, "")
        validate_parameter(prefix, self.PREFIX, str)
        if prefix and not self.PREFIX_PATTERN.fullmatch(prefix):
            raise InvalidParamError(
                f"Parameter {self.PREFIX} must be 1-16 characters of letters, "
                "digits or '._-'."
            )

    def operator_name(self) -> str:
        """Return the registered operator name."""
        return "linkable_hash"

    def operator_type(self) -> OperatorType:
        """Return the anonymizer operator type."""
        return OperatorType.Anonymize

    @classmethod
    def extract_token(cls, anonymized_value: str) -> Optional[str]:
        """Extract the hex correlation token from a prefixed operator output.

        :param anonymized_value: A value produced by this operator.
        :return: The hex token, or ``None`` when the value is not a valid
            linkable token.
        """
        if not isinstance(anonymized_value, str):
            return None
        candidate = (
            anonymized_value.rsplit(":", 1)[-1]
            if ":" in anonymized_value
            else anonymized_value
        )
        if cls.TOKEN_PATTERN.fullmatch(candidate):
            return candidate
        return None

    @classmethod
    def derive_token(
        cls,
        key: bytes,
        value: str,
        *,
        entity_type: str = "",
        domain: str = "default",
        algorithm: str = "keyed-sha256",
        token_length: int = 32,
    ) -> str:
        """Derive a token directly for callers using a streaming pipeline.

        The message framing and derivation are identical to the operator, so
        a standalone log pipeline and Presidio engine produce joinable values.

        :param key: Secret key bytes, at least 32 bytes.
        :param value: Raw PII value.
        :param entity_type: Optional entity type namespace.
        :param domain: Purpose/dataset namespace.
        :param algorithm: ``keyed-sha256`` or ``hmac-sha256``.
        :param token_length: Hex output length from 16 to 64.
        :return: Deterministic lowercase hex token.
        """
        message = cls._encode_message(domain, entity_type, value)
        return cls._derive_token(key, message, algorithm, token_length)

    @classmethod
    def _derive_token(
        cls, key: bytes, message: bytes, algorithm: str, token_length: int
    ) -> str:
        if algorithm == cls.HMAC_SHA256:
            digest = hmac.new(key, message, sha256).hexdigest()
        else:
            digest = sha256(message + key).hexdigest()
        return digest[:token_length]

    @classmethod
    def _encode_message(cls, domain: str, entity_type: str, value: str) -> bytes:
        message = f"{cls.PROTOCOL}\x1f{domain}\x1f{entity_type}\x1f{value}"
        return message.encode("utf-8")

    def _resolve_key(self, params: Dict) -> bytes:
        key = params.get(self.KEY) or os.getenv(self.KEY_ENV_VAR)
        if key is None or key == "":
            raise InvalidParamError(
                f"Parameter {self.KEY} is required for {self.operator_name()}. "
                "Provide a high-entropy key or set the "
                f"{self.KEY_ENV_VAR} environment variable."
            )
        if isinstance(key, str):
            return key.encode("utf-8")
        if isinstance(key, bytes):
            return key
        raise InvalidParamError("Parameter key must be a string or bytes value.")

    @staticmethod
    def _validate_key_length(key: bytes) -> None:
        if len(key) < LinkableHash.MIN_KEY_BYTES:
            raise InvalidParamError(
                f"Parameter key must be at least "
                f"{LinkableHash.MIN_KEY_BYTES} bytes (256 bits). Provide a "
                "cryptographically random key or set the "
                f"{LinkableHash.KEY_ENV_VAR} environment variable."
            )
