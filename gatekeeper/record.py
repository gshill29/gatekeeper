"""Trigger records: the predicate over the read buffer that opens a gate, stored as SMT-LIB2.

Every record uses the same two variables so records from different binaries compare directly:
  buf : bit-vector of 8*N bits, byte i of the buffer is bits [8N-1-8i : 8N-8-8i] (big-endian, i.e.
        byte 0 is the most significant byte, as angr lays out memory)
  len : 64-bit return value of the read call (bytes actually read)
"""
import json
import z3


def byte(buf, i, n):
    hi = 8 * n - 1 - 8 * i
    return z3.Extract(hi, hi - 7, buf)


def variables(n):
    return z3.BitVec("buf", 8 * n), z3.BitVec("len", 64)


def to_smt2(pred):
    s = z3.Solver()
    s.add(pred)
    return s.to_smt2()


def from_smt2(text):
    return z3.And(*z3.parse_smt2_string(text))


def save(path, rec):
    with open(path, "w") as f:
        json.dump(rec, f, indent=1)


def load(path):
    with open(path) as f:
        rec = json.load(f)
    if "smt2" in rec:
        rec["pred"] = from_smt2(rec["smt2"])
    return rec
