"""Extract the trigger of a gated hook with angr.

The analyst gives the hook's entry, the address the gate opens to, and (optionally) addresses to
avoid. The read call inside the hook is replaced by a stub that fills the buffer with symbolic bytes
and returns a symbolic length. Every path from the hook entry to the open address is collected; the
trigger is the disjunction of their path conditions, over the shared variables `buf` and `len`.

Usage:
  python -m gatekeeper.extract BINARY --hook hooked_read --open backdoor [--avoid ADDR ...]
         [--read read] [--size 64] [--hook-args fd,buf,n] [-o record.json]
Addresses may be symbol names or hex.
"""
import argparse, logging, sys, time
import angr, z3
from angr import claripy
from . import record
from .convert import to_z3

BUF_ADDR = 0x7F0000000000


def resolve(proj, s):
    if s is None:
        return None
    try:
        return int(s, 16)
    except ValueError:
        sym = proj.loader.find_symbol(s)
        if sym is None:
            sys.exit(f"symbol not found: {s}")
        return sym.rebased_addr


class SymbolicRead(angr.SimProcedure):
    """read(fd, buf, n): writes the shared symbolic buffer, returns a symbolic length 1..min(n, N)."""
    def run(self, fd, buf, n):
        N = self.state.globals["gk_n"]
        data, ln = self.state.globals["gk_buf"], self.state.globals["gk_len"]
        self.state.memory.store(buf, data)
        self.state.solver.add(ln >= 1, ln <= N)
        if not self.state.solver.symbolic(n):
            self.state.solver.add(ln <= self.state.solver.eval(n))
        return ln


def extract(path, hook, open_, avoid=(), read="read", size=64, hook_args="fd,buf,n", timeout=300, max_paths=64):
    t0 = time.time()
    proj = angr.Project(path, auto_load_libs=False)
    hook_a, open_a = resolve(proj, hook), resolve(proj, open_)
    avoid_a = [resolve(proj, a) for a in avoid]
    try:
        proj.hook(int(read, 16), SymbolicRead())
    except ValueError:
        proj.hook_symbol(read, SymbolicRead(), replace=True)
    args = {"fd": 0, "buf": BUF_ADDR, "n": size}
    state = proj.factory.call_state(hook_a, *[args[a.strip()] for a in hook_args.split(",")],
                                    add_options={angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
                                                 angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS})
    sym_buf = claripy.BVS("gk_buf", 8 * size, explicit_name=True)
    sym_len = claripy.BVS("gk_len", 64, explicit_name=True)
    state.globals["gk_n"], state.globals["gk_buf"], state.globals["gk_len"] = size, sym_buf, sym_len
    sm = proj.factory.simulation_manager(state)
    sm.use_technique(angr.exploration_techniques.Timeout(timeout))
    sm.explore(find=open_a, avoid=avoid_a, num_find=max_paths)
    t_explore = time.time() - t0
    if not sm.found:
        return {"ok": False, "reason": "no path to the open address", "explore_s": t_explore}
    # translate each path condition into z3 over the shared names, via SMT-LIB text
    buf, ln = record.variables(size)
    paths, foreign = [], set()
    for st in sm.found:
        cs = []
        for c in st.solver.constraints:
            v = set(c.variables)
            if not (v & {"gk_buf", "gk_len"}):
                continue
            if v - {"gk_buf", "gk_len"}:
                foreign |= v - {"gk_buf", "gk_len"}
                continue
            cs.append(to_z3(c, {"gk_buf": buf, "gk_len": ln}))
        paths.append(z3.And(*cs) if cs else z3.BoolVal(True))
    pred = z3.simplify(z3.Or(*paths)) if len(paths) > 1 else z3.simplify(paths[0])
    rec = {"ok": True, "binary": str(path), "hook": hex(hook_a), "open": hex(open_a), "size": size,
           "paths": len(paths), "explore_s": round(t_explore, 2), "smt2": record.to_smt2(pred)}
    if foreign:
        rec["warning"] = f"dropped conditions that also depend on other unknowns: {sorted(foreign)[:5]}"
    rec.update(summarize(pred, size))
    return rec


def summarize(pred, size):
    """Human-readable view: a working input, the shortest length, fixed and constrained bytes."""
    t0 = time.time()
    buf, ln = record.variables(size)
    s = z3.Solver(); s.set("timeout", 30000); s.add(pred)
    r = s.check()
    hard = time.time() - t0 > 5      # e.g. a hash gate: skip the per-byte value counts
    if r != z3.sat:
        return {"solvable": str(r), "solve_s": round(time.time() - t0, 2)}
    m = s.model()
    bval = m.eval(buf, model_completion=True).as_long()
    data = bval.to_bytes(size, "big")
    o = z3.Optimize(); o.add(pred); o.minimize(ln); o.check()
    min_len = o.model().eval(ln, model_completion=True).as_long()
    fixed, constrained = {}, []
    for i in range(min_len):
        bi = record.byte(buf, i, size)
        v = data[i]
        s2 = z3.Solver(); s2.set("timeout", 5000); s2.add(pred, bi != v)
        if s2.check() == z3.unsat:
            fixed[i] = v
            continue
        # does changing this byte alone (others as in the model) ever close the gate?
        others = [record.byte(buf, j, size) == data[j] for j in range(size) if j != i]
        s3 = z3.Solver(); s3.set("timeout", 5000); s3.add(*others, ln == min_len, z3.Not(pred))
        if s3.check() == z3.sat:
            constrained.append(i)
    # profile: per byte, "fixed" or how many values it may take (others unconstrained), capped
    profile = {}
    for i in range(min_len):
        if i in fixed:
            profile[str(i)] = "fixed"
        elif i in constrained:
            profile[str(i)] = "?" if hard else count_values(pred, record.byte(buf, i, size))
    return {"solvable": "sat", "input_hex": data[:min_len].hex(), "min_len": min_len,
            "fixed_bytes": {str(k): f"{v:02x}" for k, v in fixed.items()},
            "constrained_bytes": constrained, "profile": profile, "solve_s": round(time.time() - t0, 2)}


def count_values(pred, b, cap=16, budget_s=10):
    """Number of values byte b can take under pred (others free); '>cap' or '?' when large or slow."""
    s = z3.Solver(); s.set("timeout", 2000); s.add(pred)
    t0, n = time.time(), 0
    while n <= cap:
        if time.time() - t0 > budget_s:
            return "?"
        r = s.check()
        if r == z3.unsat:
            return n
        if r == z3.unknown:
            return "?"
        s.add(b != s.model().eval(b, model_completion=True))
        n += 1
    return f">{cap}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("binary"); ap.add_argument("--hook", required=True); ap.add_argument("--open", required=True)
    ap.add_argument("--avoid", nargs="*", default=[]); ap.add_argument("--read", default="read")
    ap.add_argument("--size", type=int, default=64); ap.add_argument("--hook-args", default="fd,buf,n")
    ap.add_argument("--timeout", type=int, default=300); ap.add_argument("-o", "--out")
    a = ap.parse_args()
    logging.getLogger("angr").setLevel(logging.ERROR)
    rec = extract(a.binary, a.hook, a.open, a.avoid, a.read, a.size, a.hook_args, a.timeout)
    if a.out:
        record.save(a.out, rec)
    show = {k: v for k, v in rec.items() if k != "smt2"}
    print("\n".join(f"{k}: {v}" for k, v in show.items()))


if __name__ == "__main__":
    main()
