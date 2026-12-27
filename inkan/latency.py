"""Latency measurement with an explicit budget.

Complaint fix: "latency" -- measure, don't guess. The dominant cost in
the prototype is Ed25519: the pure-Python fallback signs/verifies in
~hundreds of ms per commit, while the audited `cryptography` backend
is sub-ms. The report names the backend so a slow number points at
its own fix (venv install, see README) instead of hiding.
"""
import statistics
import time

from . import crypto


def percentile(values, pct):
    if not values:
        return 0.0
    s = sorted(values)
    k = min(len(s) - 1, max(0, int(round(pct / 100 * (len(s) - 1)))))
    return s[k]


def summarize(samples_ms, budget_ms=None):
    out = {
        "n": len(samples_ms),
        "p50_ms": round(percentile(samples_ms, 50), 2),
        "p95_ms": round(percentile(samples_ms, 95), 2),
        "max_ms": round(max(samples_ms), 2) if samples_ms else 0.0,
        "mean_ms": round(statistics.fmean(samples_ms), 2)
        if samples_ms else 0.0,
        "crypto_backend": crypto.backend_name(),
        "crypto_audited": crypto.is_audited(),
    }
    if budget_ms is not None:
        out["budget_ms"] = budget_ms
        out["within_budget"] = out["p95_ms"] <= budget_ms
    if not out["crypto_audited"]:
        out["fix"] = ("pure-Python Ed25519 dominates latency; install "
                      "the audited backend in your venv: "
                      ".venv/bin/pip install -e '.[crypto]' "
                      "(see README install; stock Ubuntu pip is "
                      "externally-managed, PEP 668)")
    return out


def measure(fn, n=5):
    """Run fn(i) n times, return list of elapsed ms."""
    samples = []
    for i in range(n):
        t0 = time.perf_counter()
        fn(i)
        samples.append((time.perf_counter() - t0) * 1000)
    return samples


def bench_auto_commit(n=5, budget_ms=None):
    """End-to-end auto write (prepare+grant+commit) on the demo policy,
    local sink only. Human approval wait is excluded by design."""
    import os
    import tempfile
    from .cli import make_runtime
    with tempfile.TemporaryDirectory() as td:
        reports, scratch = os.path.join(td, "reports"), \
            os.path.join(td, "scratch")
        os.makedirs(os.path.join(reports, "weekly"))
        os.makedirs(scratch)
        with open(os.path.join(reports, "weekly", "q1.txt"), "w") as f:
            f.write("Q1 numbers")
        rt = make_runtime(reports, scratch)

        def one(i):
            rid = rt.prepare("assistant", "save_note",
                             {"name": f"bench-{i}.txt", "text": "hi"})
            rt.commit(rid, rt.auto_grant(rid))
        return summarize(measure(one, n), budget_ms=budget_ms)


def format_report(rep):
    lines = [f"latency: n={rep['n']} p50={rep['p50_ms']}ms "
             f"p95={rep['p95_ms']}ms max={rep['max_ms']}ms "
             f"backend={rep['crypto_backend']}"]
    if "budget_ms" in rep:
        lines.append(f"budget: p95 <= {rep['budget_ms']}ms -> "
                     f"{'PASS' if rep['within_budget'] else 'OVER'}")
    if rep.get("fix"):
        lines.append("fix: " + rep["fix"])
    return "\n".join(lines)
