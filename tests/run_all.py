"""End-to-end check on the synthetic hooks.

1. Extract a trigger record from every built hook (gcc and clang, -O2).
2. Feed each extracted input to the real binary and check it prints OPEN (and that a wrong input
   prints CLOSED).
3. Compare the pairs whose true relation is known by construction and check the verdict.
Writes tests/results.json and tests/records/*.json.
"""
import json, pathlib, subprocess, sys, time, logging
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from gatekeeper.extract import extract
from gatekeeper.compare import compare
from gatekeeper import record

B = ROOT / "tests" / "hooks" / "build"
R = ROOT / "tests" / "records"; R.mkdir(exist_ok=True)
logging.getLogger("angr").setLevel(logging.ERROR)

EXPECT = []
for g in ("g1_literal", "g2_xor", "g3_multi", "g4_template", "g5_equiv", "g6_subset", "g7_hash"):
    EXPECT.append((f"{g}_gcc", f"{g}_clang", "identical", "same gate, two compilers"))
for cc in ("gcc", "clang"):
    EXPECT += [(f"g2_xor_{cc}", f"g5_equiv_{cc}", "identical", "same trigger, word vs byte-by-byte code"),
               (f"g6_subset_{cc}", f"g2_xor_{cc}", "subset (A within B)", "extra condition"),
               (f"g3_multi_{cc}", f"g2_xor_{cc}", "subset (A within B)", "multi-field contains the XOR magic"),
               (f"g3_multi_{cc}", f"g4_template_{cc}", "same-template", "same builder, new constants"),
               (f"g1_literal_{cc}", f"g2_xor_{cc}", "different", "unrelated magic")]
EXPECT += [("g3_multi_gcc", "g4_template_clang", "same-template", "template across compilers")]


def run_bin(path, data):
    return subprocess.run([str(path)], input=data, capture_output=True, timeout=10).stdout.decode().strip()


def main():
    res = {"extract": {}, "compare": []}
    recs = {}
    for b in sorted(B.iterdir()):
        t = time.time()
        rec = extract(str(b), "hooked_read", "backdoor", timeout=120)
        rec["wall_s"] = round(time.time() - t, 2)
        if rec.get("solvable") == "sat":
            data = bytes.fromhex(rec["input_hex"])
            rec["runs_open"] = run_bin(b, data) == "OPEN"
            rec["wrong_input_closed"] = run_bin(b, bytes(len(data) or 1)) == "CLOSED"
        record.save(R / f"{b.name}.json", rec)
        recs[b.name] = record.load(R / f"{b.name}.json")
        res["extract"][b.name] = {k: rec.get(k) for k in ("ok", "paths", "solvable", "input_hex", "min_len",
                                                          "constrained_bytes", "profile", "runs_open", "wrong_input_closed",
                                                          "explore_s", "solve_s", "wall_s", "warning")}
        print(b.name, res["extract"][b.name], flush=True)
    for a, b, want, why in EXPECT:
        got = compare(recs[a], recs[b])
        res["compare"].append({"a": a, "b": b, "expected": want, "got": got["verdict"], "ok": got["verdict"] == want,
                               "why": why, "seconds": got["seconds"], **{k: v for k, v in got.items() if k.startswith("fixed_byte")}})
        print(a, b, want, "->", got, flush=True)
    ok_open = sum(bool(v.get("runs_open")) for v in res["extract"].values())
    res["summary"] = {"binaries": len(res["extract"]), "input_opens_real_binary": ok_open,
                      "compare_correct": sum(c["ok"] for c in res["compare"]), "compare_total": len(res["compare"])}
    (ROOT / "tests" / "results.json").write_text(json.dumps(res, indent=1))
    print(res["summary"])


if __name__ == "__main__":
    main()
