"""Compare two trigger records.

Verdicts, strongest first:
  identical     - the two gates accept exactly the same inputs (one solver query: no input opens one
                  gate but not the other)
  subset        - every input that opens A also opens B (or the reverse)
  same-template - same byte profile with different values: the same offsets are fixed, the same
                  offsets are free or bounded to the same number of values, same minimum length.
                  This is semantic (computed from the predicate, not its syntax), so it survives
                  compiler differences. Read it as "a builder or template with per-build constants";
                  it does not check that bounded bytes share the same relation (e.g. a checksum).
  overlap       - some input opens both
  different     - no input opens both and the shapes differ

Usage: python -m gatekeeper.compare A.json B.json [more.json ...]   (all pairs)
"""
import itertools, sys, time
import z3
from . import record


def solve(*fs, timeout=30000):
    s = z3.Solver(); s.set("timeout", timeout); s.add(*fs)
    return s.check()


def compare(a, b):
    t0 = time.time()
    if a["size"] != b["size"]:
        return {"verdict": "error", "reason": "records use different buffer sizes; re-extract with the same --size"}
    pa, pb = a["pred"], b["pred"]
    a_not_b = solve(pa, z3.Not(pb))
    b_not_a = solve(pb, z3.Not(pa))
    if z3.unknown in (a_not_b, b_not_a):
        verdict = "unknown (solver timeout)"
    elif a_not_b == z3.unsat and b_not_a == z3.unsat:
        verdict = "identical"
    elif a_not_b == z3.unsat:
        verdict = "subset (A within B)"
    elif b_not_a == z3.unsat:
        verdict = "subset (B within A)"
    elif a.get("profile") and a.get("profile") == b.get("profile") and a.get("min_len") == b.get("min_len"):
        verdict = "same-template"
    elif solve(pa, pb) == z3.sat:
        verdict = "overlap"
    else:
        verdict = "different"
    out = {"verdict": verdict, "seconds": round(time.time() - t0, 3)}
    if verdict == "same-template":
        fa, fb = a.get("fixed_bytes", {}), b.get("fixed_bytes", {})
        out["fixed_byte_values_A_vs_B"] = {k: f"{fa[k]}/{fb[k]}" for k in fa if fb.get(k) != fa[k]}
    return out


def main():
    recs = [(p, record.load(p)) for p in sys.argv[1:]]
    for (na, a), (nb, b) in itertools.combinations(recs, 2):
        if not (a.get("ok") and b.get("ok")):
            continue
        print(na, "vs", nb, compare(a, b))


if __name__ == "__main__":
    main()
