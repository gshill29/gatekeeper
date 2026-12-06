# gatekeeper

Extract the input condition that opens a gated hook, and compare gates across samples.

A gated hook (for example a hooked `read` that hands control to a backdoor only when the data starts
with a magic value) behaves like clean code on almost every input, so traffic review, fuzzing and
random testing don't trip it. gatekeeper takes a hook an analyst has already found and returns:

- **the trigger**: the exact condition on the bytes read (as an SMT formula), plus one input that
  satisfies it;
- **a comparison** between two hooks: identical, subset, same template with different constants,
  overlapping, or different.

Two hooks can be compared even when they were written differently, compiled by different compilers or
built for different targets, because the comparison is on the set of inputs they accept, not on code.

## Results on the synthetic test hooks

Seven gate styles, each built with gcc and clang at -O2 (14 binaries, `tests/hooks/`):

| Hook | Gate | Extracted input opens the real binary | Time |
| --- | --- | --- | --- |
| g1_literal | `memcmp` against a 7-byte literal | yes (both compilers) | 0.1 s |
| g2_xor | 32-bit word XOR key == constant (no literal of the trigger in the source) | yes | 0.1 s |
| g3_multi | length ≥ 24, XOR magic, command byte, bounded argument, checksum byte | yes | 0.2 s |
| g4_template | g3 with new magic, key and command byte | yes | 0.2 s |
| g5_equiv | g2's trigger written byte by byte | yes | 0.1 s |
| g6_subset | g2 plus one extra byte | yes | 0.1 s |
| g7_hash | FNV-1a of the first 16 bytes == constant | yes | 80–100 s |

All 14 extracted inputs print `OPEN` when fed to the real binary; an all-zero input prints `CLOSED`.

Comparisons with a known answer: **18 of 18 correct**, each under 0.03 s.

| Pair | Verdict |
| --- | --- |
| every gate, gcc vs clang (7 pairs) | identical |
| g2 (word compare) vs g5 (byte-by-byte) | identical |
| g6 vs g2 | subset |
| g3 vs g2 | subset |
| g3 vs g4, same compiler and across compilers | same-template, with the differing fixed bytes listed |
| g1 vs g2 | different |

Raw output: `tests/results.json`; one record per binary in `tests/records/`.

## Analyst workflow

1. In IDA (or any disassembler), find three addresses: the hook's entry, the address the gate opens
   to (the backdoor branch target or function), and optionally addresses to avoid (the normal return).
2. Extract:
   ```
   python -m gatekeeper.extract SAMPLE --hook 0x4011a0 --open 0x401170 -o sample.json
   ```
   Symbols work in place of hex. Output: path count, a working input (`input_hex`), the minimum
   length, which byte offsets are fixed and to what, which are bounded, and the trigger formula.
3. Compare any number of records (all pairs):
   ```
   python -m gatekeeper.compare a.json b.json c.json
   ```

Options for real hooks:

| Option | Default | Use |
| --- | --- | --- |
| `--read` | `read` | Symbol or address of the read-like call the hook wraps (e.g. a `read4` wrapper, or the address of the original function an inline patch jumps to) |
| `--hook-args` | `fd,buf,n` | Argument order of the hook itself |
| `--size` | 64 | Bytes of symbolic buffer; records compare only at the same size |
| `--avoid` | none | Addresses that mean "gate stayed closed"; speeds up the search |
| `--timeout` | 300 s | Exploration limit |

## How it works

- angr starts execution at the hook's entry. The call to `read` is replaced by a stub that fills the
  buffer with symbolic bytes and returns a symbolic length.
- Every path from the entry to the open address is collected (`paths`); the trigger is the
  disjunction of their path conditions, rewritten over two shared variables, `buf` and `len`, so
  records from different binaries are directly comparable.
- `compare` asks Z3 whether any input opens one gate but not the other, in each direction. Neither:
  identical. One direction only: subset. Otherwise it checks the byte profile and then for any
  shared input.

## Limits

- **same-template is weak for simple gates.** It means "same offsets fixed, same freedoms, same
  minimum length, different values". Any two gates that compare four bytes at offset 0 share that
  profile. Treat it as evidence only when the profile is distinctive (several fields, bounded bytes,
  an unusual length). It also does not check that bounded bytes obey the same relation (two
  different checksums with the same profile match).
- **Hash and crypto gates.** Z3 inverted the 16-byte FNV-1a gate here in about a minute; a
  cryptographic hash or HMAC will not invert. The formula is still extracted and two such gates can
  still be compared (same constant, same structure), but no working input comes back.
- **State across calls.** Gates that need a sequence of reads, a prior handshake or global state are
  not modelled; the stub models one read.
- **Exploration.** Large hooks, loops over the buffer and indirect calls can exhaust paths or time.
  Conditions that mix the buffer with other unknowns (environment, earlier memory) are dropped and
  reported in `warning`.
- **Synthetic only so far.** Results above are on test hooks written for this repo, x86-64 Linux.
  angr also handles ARM and MIPS, untested here.

## Prior work

Brumley, Hartwig, Liang, Newsome, Song and Yin, *Automatically Identifying Trigger-based Behavior in
Malware* (Botnet Detection, 2008), found trigger conditions with mixed concrete and symbolic
execution. TriggerScope (Fratantonio et al., IEEE S&P 2016) did static trigger analysis for Android
logic bombs. gatekeeper's addition is the comparison step: gates as formulas over a shared buffer, so
equivalence, containment and shared templates are solver questions.

## Setup and tests

```
pip install -r requirements.txt
make -C tests/hooks          # builds the 14 test binaries (gcc and clang)
python tests/run_all.py      # about 3 minutes, mostly the hash gate
```
