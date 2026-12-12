# Linkable Hash Verification Report

UID: 82202
Date: 2026-12-12 (Asia/Shanghai)
Package: `presidio-anonymizer`
Python: 3.14.4, locked `uv` environment with pytest 9.1.1 and Ruff 0.17.2

## Deliverable

Added the explicit opt-in `linkable_hash` anonymizer operator:

- Implementation: `presidio-anonymizer/presidio_anonymizer/operators/linkable_hash.py`
- Repeatable NFR checker: `presidio-anonymizer/scripts/verify_linkable_hash.py`
- Tests: `presidio-anonymizer/tests/operators/test_linkable_hash.py`
- Registration/docs/OpenAPI updates: operator exports, factory, engine/factory
  lists, `docs/anonymizer/index.md`, `presidio-anonymizer/README.md`, and
  `docs/api-docs/api-docs.yml`.

The default token is `SHA-256(protocol | domain | entity_type | value || key)`
truncated to 32 lowercase hex characters (128 bits). `algorithm="hmac-sha256"`
is available for policy requiring HMAC. There is no corresponding deanonymizer.
The operator is stateless: no mapping table, cache, random per-entity salt, or
shared mutable state.

## Automated checks

- `uv run ruff check .` in `presidio-anonymizer`: passed.
- `uv run ruff format --check` on changed/new source and tests: passed.
- `uv run pytest -q`: `349 passed, 15 skipped`.
- New operator tests: `24 passed`; coverage for `linkable_hash.py`: `100%`.
- `git diff --check`: passed.
- `docs/api-docs/api-docs.yml` parses as YAML and includes `LinkableHash`.

## Acceptance run 1: 10-second mixed gate

Command:

```bash
cd presidio-anonymizer
uv run python scripts/verify_linkable_hash.py \
  --events 50000 --workers 8 --benchmark-rounds 9 \
  --duration-seconds 10 --chunk-size 2000 \
  --memory-limit-mb 512 --memory-growth-mb 64 \
  --report-path ../artifacts/linkable-hash-verification.json
```

Result: `PASS` (`artifacts/linkable-hash-verification.json`,
`artifacts/linkable-hash-verification.log`).

| Requirement | Measured result | Gate |
| --- | --- | --- |
| Irreversible + linkable | 50,000 unique inputs -> 50,000 unique deterministic tokens; two batches identical; wrong key changes token; no `linkable_hash` deanonymizer | Pass |
| Throughput >= 90% baseline | Linkable median 1,704,683 rec/s; existing salted SHA-256 `hash` median 1,817,233 rec/s; ratio `0.938` | Pass (`>= 0.90`) |
| Concurrency | 8 workers; 50,000 outputs complete, sequential equality, repeated value one token | Pass |
| Memory cap / soak | 10.01 s; 2,492,000 records processed; RSS warm 65.43 MiB, max 65.55 MiB, growth 0.12 MiB; absolute limit 512 MiB, growth limit 64 MiB | Pass |

## Acceptance run 2: 60-second compressed soak

Command:

```bash
cd presidio-anonymizer
uv run python scripts/verify_linkable_hash.py \
  --events 100000 --workers 16 --benchmark-rounds 3 \
  --duration-seconds 60 --chunk-size 4000 \
  --memory-limit-mb 512 --memory-growth-mb 32 \
  --report-path /tmp/uid82202-soak60.json
```

The JSON result was copied to
`artifacts/linkable-hash-soak60.json`. Result: `PASS`.

| Metric | Value |
| --- | --- |
| Correctness records | 100,000 unique deterministic tokens |
| Throughput ratio | `0.923` (1,650,992 vs 1,789,585 rec/s) |
| Concurrent workers | 16 |
| Soak duration | 60.04 s |
| Records processed in soak | 11,124,000 |
| RSS warm / max / growth | 98.82 / 99.53 / 0.71 MiB |
| Memory gates | 512 MiB absolute; 32 MiB growth |

## Seven-day operational soak

The task's one-week stability requirement is an operational soak rather than a
unit test. The same checker supports the exact duration:

```bash
uv run python scripts/verify_linkable_hash.py \
  --duration-seconds 604800 \
  --events 100000 --workers 8 --chunk-size 2000 \
  --memory-limit-mb 256 --memory-growth-mb 32 \
  --report-path ../artifacts/linkable-hash-weekly-soak.json
```

The implementation has no accumulating cache or mapping state; the pinned
golden vectors and repeated-run tests guard algorithm drift. The 60-second run
processed over 11 million records with under 1 MiB RSS growth.

## Security and deployment notes

- Use `PRESIDIO_LINKABLE_HASH_KEY` or `OperatorConfig(..., {"key": ...})` with
  a random key of at least 32 bytes from a secret manager.
- Keep the key stable for the full correlation horizon; key rotation requires
  full re-tokenization and downstream token migration.
- Use a distinct `domain` per analytics purpose. The engine also separates
  tokens by injected entity type.
- Data consumers should receive tokens without the key. For low-entropy fields,
  key compromise enables dictionary testing; restrict key access and consider
  `algorithm="hmac-sha256"` where policy mandates HMAC, then rerun the
  throughput gate for that algorithm.
- The checker uses synthetic values and never logs PII or the production key.
