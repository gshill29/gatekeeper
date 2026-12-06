"""Convert angr's claripy ASTs to z3 (angr 10 ships claripy in Rust with no z3 bridge)."""
import functools
import z3


def to_z3(e, names):
    """names: dict claripy variable name -> z3 expression to use for it."""
    cache = {}

    def go(x):
        if isinstance(x, (bool, int)):
            return x
        k = x.hash()
        if k in cache:
            return cache[k]
        op, a = x.op, x.args
        if op == "BVS":
            if a[0] not in names:
                raise KeyError(a[0])
            r = names[a[0]]
        elif op == "BVV":
            r = z3.BitVecVal(a[0], a[1])
        elif op == "BoolV":
            r = z3.BoolVal(a[0])
        elif op == "BoolS":
            r = z3.Bool(a[0])
        elif op == "Extract":
            r = z3.Extract(a[0], a[1], go(a[2]))
        elif op == "ZeroExt":
            r = z3.ZeroExt(a[0], go(a[1]))
        elif op == "SignExt":
            r = z3.SignExt(a[0], go(a[1]))
        elif op == "Reverse":
            v = go(a[0]); n = v.size() // 8
            r = z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(n)]) if n > 1 else v
        elif op in ("Concat", "And", "Or", "__add__", "__mul__", "__and__", "__or__", "__xor__"):
            vs = [go(y) for y in a]
            f = {"Concat": lambda *v: z3.Concat(*v), "And": z3.And, "Or": z3.Or}.get(op)
            if f:
                r = f(*vs)
            else:
                g = {"__add__": lambda p, q: p + q, "__mul__": lambda p, q: p * q, "__and__": lambda p, q: p & q,
                     "__or__": lambda p, q: p | q, "__xor__": lambda p, q: p ^ q}[op]
                r = functools.reduce(g, vs)
        else:
            vs = [go(y) for y in a]
            r = {
                "__sub__": lambda p, q: p - q, "__invert__": lambda p: ~p, "__neg__": lambda p: -p,
                "__eq__": lambda p, q: p == q, "__ne__": lambda p, q: p != q, "Not": z3.Not,
                "ULT": z3.ULT, "ULE": z3.ULE, "UGT": z3.UGT, "UGE": z3.UGE,
                "SLT": lambda p, q: p < q, "SLE": lambda p, q: p <= q, "SGT": lambda p, q: p > q, "SGE": lambda p, q: p >= q,
                "__lshift__": lambda p, q: p << q, "__rshift__": lambda p, q: p >> q, "LShR": z3.LShR,
                "__floordiv__": z3.UDiv, "__mod__": z3.URem, "SDiv": lambda p, q: p / q, "SMod": z3.SRem,
                "RotateLeft": z3.RotateLeft, "RotateRight": z3.RotateRight, "If": z3.If,
            }[op](*vs)
        cache[k] = r
        return r

    return go(e)
