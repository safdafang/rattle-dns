# Contributing

Contributions that strengthen formal proofs, expand RFC resource record coverage, or add differential and hostile-packet test cases are welcome.

## Verification requirements

Every pull request must pass the full CI suite:

- No `unsafe` blocks in `.rt` sources.
- No `proved = False` or `unproved` attributes in `BUILD.bazel`.
- No `axiom` declarations or `?` holes in `.antt` files.
- All targets build and pass `bazel test //...` cleanly under `#![total]`.
- Differential and hostile CVE-like packet tests (`tools/diff_test.py`) pass with zero mismatches and zero panics.
