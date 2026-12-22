# Coverage Record

**Version:** 0.2.0, 2026-12-22
**Tools:** GCC 12.2, gcovr 5.2, `--exclude-unreachable-branches`
**Scope:** `src/` and `include/` of the four modules. `vendor/` is measured in its own
repositories.

| | Lines | Functions | Branches |
|---|---|---|---|
| Result | 99.7 % | 100 % | 99.5 % |
| Limit in CI | 95 % | | 90 % |

| File | Branches |
|---|---|
| `sotif-gate/src/SotifPlausibilityGate.cpp` | 111 of 112 |
| `v2x-trust-extension/src/V2xNetworkAdapter.cpp` | 50 of 50 |
| `v2x-trust-extension/src/V2xTrustVerifier.cpp` | 21 of 21 |
| `pqc-signature-extension/src/HybridAuthGate.cpp` | 14 of 14 |

## Code without coverage

| Place in `SotifPlausibilityGate.cpp` | Reason |
|---|---|
| `MonotonicMs()`, error branch of `clock_gettime()` | `CLOCK_MONOTONIC` does not fail on a running Linux system. In this branch the function returns 0; a candidate then appears to be in the future and is rejected, which is the safe side |

## Mutation check

Coverage shows that a line has been executed. To see whether the tests would notice an
error in it, 37 deliberate faults were built into the four modules one at a time, for
example a changed comparison, a missing check or a counter that is not reset. The tests
found all 37.

## Not measured

- MC/DC, which ISO 26262-6 recommends for ASIL D at unit level.
- Coverage on the target. The tests run on the host; CI also compiles the modules for
  Cortex-A53 and Cortex-M7 and limits their stack frames to 1,024 bytes.
- Tool qualification of the compiler and of gcov (ISO 26262-8, clause 11).
