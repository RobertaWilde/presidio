#!/usr/bin/env python3
"""Repeatable acceptance check for the linkable_hash operator.

This script exercises the five operational requirements from the task:

1. Tokens are irreversible without the key but identical for the same
   key/domain/entity/value across batches and threads.
2. Default throughput is at least 90% of the existing deterministic salted
   SHA-256 ``hash`` operator used as the local baseline.
3. Processing uses bounded chunks and reports process RSS against a hard
   memory limit.
4. Threaded processing is complete and deterministic.
5. A repeated soak loop checks for RSS growth; pass
   ``--duration-seconds 604800`` for a seven-day production soak.

The built-in key is only a fixed verification fixture. Production runs must
pass ``--key`` or set ``PRESIDIO_LINKABLE_HASH_KEY`` to a random secret of at
least 32 bytes stored in a secret manager.
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import resource
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Optional

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from presidio_anonymizer.operators import (  # noqa: E402
    Hash,
    LinkableHash,
    OperatorsFactory,
)

VERIFICATION_KEY = b"verify-only-key-0123456789abcdef"


class VerificationReport:
    """Collect pass/fail checks and machine-readable metrics."""

    def __init__(self) -> None:
        self.checks: List[Dict[str, object]] = []
        self.metrics: Dict[str, object] = {}

    def record(self, name: str, passed: bool, detail: str = "") -> None:
        """Record and print one acceptance check."""
        self.checks.append({"name": name, "passed": passed, "detail": detail})
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] {name}: {detail}")

    @property
    def ok(self) -> bool:
        """Return whether every recorded check passed."""
        return all(check["passed"] for check in self.checks)

    def to_dict(self) -> Dict[str, object]:
        """Return a JSON-serializable report dictionary."""
        return {"ok": self.ok, "checks": self.checks, "metrics": self.metrics}


def resolve_key(args: argparse.Namespace) -> bytes:
    """Resolve the CLI key, environment key, or fixed verification fixture."""
    key = args.key or os.getenv(LinkableHash.KEY_ENV_VAR) or VERIFICATION_KEY
    if isinstance(key, str):
        return key.encode("utf-8")
    return key


def read_rss_mb() -> Optional[float]:
    """Return current resident memory in MiB on Linux, or peak RSS fallback."""
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                kibibytes = int(line.split()[1])
                return round(kibibytes / 1024, 2)
    except (OSError, IndexError, ValueError):
        pass
    try:
        return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 2)
    except Exception:
        return None


def make_records(event_count: int) -> List[str]:
    """Create deterministic synthetic email-like records."""
    return [f"customer-{index:08d}@example.com" for index in range(event_count)]


def check_correctness(
    report: VerificationReport,
    operator: LinkableHash,
    key: bytes,
    records: List[str],
) -> Dict[str, object]:
    """Check stable linkage, namespace separation, and no reversal path."""
    params = {
        "key": key,
        "algorithm": LinkableHash.DEFAULT_ALGORITHM,
        "domain": "analytics-verification",
        "entity_type": "EMAIL_ADDRESS",
        "token_length": 32,
    }
    first_batch = [operator.operate(value, params) for value in records]
    second_batch = [operator.operate(value, params) for value in records]

    unique_inputs = len(set(records))
    unique_tokens = len(set(first_batch))
    deterministic = first_batch == second_batch
    hex_only = all(
        LinkableHash.extract_token(token) is not None for token in first_batch
    )
    no_plaintext = all(
        record not in token for record, token in zip(records, first_batch)
    )

    wrong_key_params = dict(params, key=b"x" * 32)
    wrong_key_token = operator.operate(records[0], wrong_key_params)
    key_separation = wrong_key_token != first_batch[0]

    factory_names = OperatorsFactory().get_deanonymizers()
    no_deanonymizer = "linkable_hash" not in factory_names

    passed = (
        deterministic
        and unique_tokens == unique_inputs
        and hex_only
        and no_plaintext
        and key_separation
        and no_deanonymizer
    )
    detail = (
        f"records={len(records)}, unique_tokens={unique_tokens}, "
        f"deterministic={deterministic}, key_separation={key_separation}, "
        f"no_deanonymizer={no_deanonymizer}"
    )
    report.record("irreversible-and-linkable", passed, detail)
    report.metrics["correctness"] = {
        "records": len(records),
        "unique_tokens": unique_tokens,
        "first_token_sample": first_batch[0],
    }
    return params


def median_rate(run, sample_count: int, rounds: int) -> float:
    """Return the median records-per-second rate for a benchmark callable."""
    run()
    rates = []
    for _ in range(rounds):
        started = time.perf_counter()
        run()
        elapsed = time.perf_counter() - started
        rates.append(sample_count / elapsed)
    return sorted(rates)[rounds // 2]


def check_throughput(
    report: VerificationReport,
    operator: LinkableHash,
    key: bytes,
    records: List[str],
    rounds: int,
    min_ratio: float,
) -> None:
    """Compare linkable-token throughput with the salted hash baseline."""
    sample_count = min(len(records), 20_000)
    samples = records[:sample_count]
    linkable_params = {
        "key": key,
        "algorithm": LinkableHash.DEFAULT_ALGORITHM,
        "domain": "analytics-verification",
        "entity_type": "EMAIL_ADDRESS",
    }
    baseline = Hash()
    baseline_params = {"hash_type": "sha256", "salt": key}

    linkable_rate = median_rate(
        lambda: [operator.operate(value, linkable_params) for value in samples],
        sample_count,
        rounds,
    )
    baseline_rate = median_rate(
        lambda: [baseline.operate(value, baseline_params) for value in samples],
        sample_count,
        rounds,
    )
    ratio = linkable_rate / baseline_rate if baseline_rate else 0.0
    passed = ratio >= min_ratio

    detail = (
        f"linkable={linkable_rate:,.0f} rec/s, baseline_hash={baseline_rate:,.0f} "
        f"rec/s, ratio={ratio:.3f}, required>={min_ratio:.2f}"
    )
    report.record("throughput-at-least-90-percent-baseline", passed, detail)
    report.metrics["throughput"] = {
        "sample_count": sample_count,
        "rounds": rounds,
        "linkable_records_per_second": round(linkable_rate),
        "baseline_hash_records_per_second": round(baseline_rate),
        "ratio": round(ratio, 4),
        "required_ratio": min_ratio,
    }


def check_concurrency(
    report: VerificationReport,
    operator: LinkableHash,
    params: Dict[str, object],
    records: List[str],
    workers: int,
) -> None:
    """Verify threaded execution returns every record identically."""
    expected = [operator.operate(value, params) for value in records]
    with ThreadPoolExecutor(max_workers=workers) as executor:
        actual = list(
            executor.map(lambda value: operator.operate(value, params), records)
        )
        repeated = list(
            executor.map(
                lambda _: operator.operate(records[0], params),
                range(min(1000, len(records))),
            )
        )

    passed = (
        len(actual) == len(records) and actual == expected and len(set(repeated)) == 1
    )
    repeated_unique = len(set(repeated))
    detail = (
        f"workers={workers}, records={len(records)}, "
        f"repeated_same_token_unique={repeated_unique}"
    )
    report.record(
        "concurrent-processing-no-race-or-gap",
        passed,
        detail,
    )
    report.metrics["concurrency"] = {"workers": workers, "records": len(records)}


def check_memory_and_soak(
    report: VerificationReport,
    operator: LinkableHash,
    params: Dict[str, object],
    records: List[str],
    args: argparse.Namespace,
) -> None:
    """Run bounded chunks and enforce absolute and growth RSS limits."""
    gc.collect()
    rss_before = read_rss_mb()
    chunk_size = max(1, args.chunk_size)

    def process_chunk(chunk: List[str], executor: Optional[ThreadPoolExecutor]) -> int:
        if executor is None:
            tokens = [operator.operate(value, params) for value in chunk]
        else:
            tokens = list(
                executor.map(lambda value: operator.operate(value, params), chunk)
            )
        if not tokens or any(
            LinkableHash.extract_token(token) is None for token in tokens
        ):
            raise RuntimeError("Soak chunk produced an invalid token")
        return len(tokens)

    pool = ThreadPoolExecutor(max_workers=args.workers) if args.workers > 1 else None
    processed = 0
    max_rss = rss_before or 0.0
    warm_rss: Optional[float] = None
    last_sample = 0.0
    started = time.monotonic()

    try:
        if args.duration_seconds > 0:
            deadline = started + args.duration_seconds
            while time.monotonic() < deadline:
                for start in range(0, len(records), chunk_size):
                    chunk = records[start : start + chunk_size]
                    processed += process_chunk(chunk, pool)
                    now = time.monotonic()
                    if warm_rss is None:
                        warm_rss = read_rss_mb()
                        if warm_rss is not None:
                            max_rss = max(max_rss, warm_rss)
                    if now - last_sample >= 1.0:
                        current_rss = read_rss_mb()
                        if current_rss is not None:
                            max_rss = max(max_rss, current_rss)
                            if current_rss > args.memory_limit_mb:
                                raise MemoryError(
                                    f"RSS {current_rss} MiB exceeds limit "
                                    f"{args.memory_limit_mb} MiB"
                                )
                        last_sample = now
                    if time.monotonic() >= deadline:
                        break
        else:
            for _ in range(max(1, args.soak_rounds)):
                for start in range(0, len(records), chunk_size):
                    chunk = records[start : start + chunk_size]
                    processed += process_chunk(chunk, pool)
            gc.collect()
            warm_rss = read_rss_mb()
            max_rss = warm_rss or max_rss
    finally:
        if pool is not None:
            pool.shutdown(wait=True)

    gc.collect()
    final_rss = read_rss_mb()
    if final_rss is not None:
        max_rss = max(max_rss, final_rss)
    baseline_rss = warm_rss if warm_rss is not None else rss_before or 0.0
    growth = max(0.0, round(max_rss - baseline_rss, 2))
    memory_ok = max_rss <= args.memory_limit_mb and growth <= args.memory_growth_mb
    duration = round(time.monotonic() - started, 2)

    detail = (
        f"mode={'duration' if args.duration_seconds > 0 else 'rounds'}, "
        f"processed={processed}, duration={duration}s, rss_warm={baseline_rss}MiB, "
        f"rss_max={max_rss}MiB, growth={growth}MiB, "
        f"limits=({args.memory_limit_mb}MiB absolute, "
        f"{args.memory_growth_mb}MiB growth)"
    )
    report.record("bounded-memory-and-soak-no-growth", memory_ok, detail)
    report.metrics["memory_soak"] = {
        "mode": "duration" if args.duration_seconds > 0 else "rounds",
        "processed_records": processed,
        "duration_seconds": duration,
        "rss_warm_mib": baseline_rss,
        "rss_max_mib": max_rss,
        "rss_growth_mib": growth,
        "absolute_limit_mib": args.memory_limit_mb,
        "growth_limit_mib": args.memory_growth_mb,
        "chunk_size": chunk_size,
    }


def parse_args() -> argparse.Namespace:
    """Parse the verification command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--events", type=int, default=20_000, help="Synthetic record count"
    )
    parser.add_argument(
        "--workers", type=int, default=8, help="Concurrent worker threads"
    )
    parser.add_argument(
        "--benchmark-rounds", type=int, default=7, help="Benchmark median rounds"
    )
    parser.add_argument(
        "--throughput-min-ratio",
        type=float,
        default=0.90,
        help="Minimum linkable/baseline throughput ratio",
    )
    parser.add_argument(
        "--chunk-size", type=int, default=2_000, help="Bounded processing chunk"
    )
    parser.add_argument(
        "--duration-seconds", type=float, default=3.0, help="Soak duration"
    )
    parser.add_argument(
        "--soak-rounds", type=int, default=5, help="Soak rounds when duration is 0"
    )
    parser.add_argument(
        "--memory-limit-mb", type=float, default=512.0, help="Hard RSS limit"
    )
    parser.add_argument(
        "--memory-growth-mb", type=float, default=64.0, help="Allowed RSS growth"
    )
    parser.add_argument("--key", default=None, help="Secret key string (>=32 bytes)")
    parser.add_argument(
        "--report-path", default=None, help="Write JSON report to this path"
    )
    return parser.parse_args()


def main() -> int:
    """Run all acceptance checks and return the process exit code."""
    args = parse_args()
    report = VerificationReport()
    key = resolve_key(args)
    operator = LinkableHash()
    records = make_records(max(1, args.events))

    print("Linkable hash acceptance verification")
    print(
        f"Python {sys.version.split()[0]}; "
        f"records={len(records)}; workers={args.workers}"
    )

    params = check_correctness(report, operator, key, records)
    check_throughput(
        report,
        operator,
        key,
        records,
        args.benchmark_rounds,
        args.throughput_min_ratio,
    )
    check_concurrency(report, operator, params, records, args.workers)
    check_memory_and_soak(report, operator, params, records, args)

    payload = report.to_dict()
    if args.report_path:
        report_path = Path(args.report_path)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        print(f"JSON report written to {report_path}")

    print("RESULT:", "PASS" if report.ok else "FAIL")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
