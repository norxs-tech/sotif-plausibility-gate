# Coverage Record

**Version:** 0.3.6, 2026-12-29
**Tools:** GCC 13.3, gcovr 7.0, `--exclude-unreachable-branches`; MC/DC with GCC 14.2,
`-fcondition-coverage`, `tools/check_mcdc.py`
**Scope:** `src/` and `include/` of the four modules. `vendor/` is measured in its own
repositories.

| | Lines | Functions | Branches |
|---|---|---|---|
| Result | 100 % | 100 % | 100 % |
| Limit in CI | 95 % | | 90 % |

| File | Branches |
|---|---|
| `sotif-gate/src/SotifPlausibilityGate.cpp` | 114 of 114 |
| `v2x-trust-extension/src/V2xNetworkAdapter.cpp` | 50 of 50 |
| `v2x-trust-extension/src/V2xTrustVerifier.cpp` | 23 of 23 |
| `pqc-signature-extension/src/HybridAuthGate.cpp` | 14 of 14 |

## MC/DC

| Decisions | Result |
|---|---:|
| With several conditions: conditions with MC/DC | **46 of 46** |
| With one condition: true and false | **50 of 50** |

CI runs the tool on every push. It fails if a condition is open, unless a table in this record lists the
decision with its file and the reason. The record lists none.

## Reached only by fault injection

`SotifGateEventHandler()` rejects every candidate when `clock_gettime()` returns an error. The tests are
linked with a clock of their own (`support/TestClock.cpp`), which returns this error on request and
otherwise the time that the test sets. No result depends on the load of the host.

## Check of the tests

Coverage shows that a condition was exercised. Whether a test would notice an error in it is another
question: every condition of the modules was replaced by true and by false, one at a time, and the tests
ran with AddressSanitizer and UndefinedBehaviorSanitizer. In 193 of 194 cases a test failed. One replacement
has no effect on the result:

| Condition replaced by true | Reason |
|---|---|
| `consecutiveAccepts_ < config_.recoveryAcceptCount` in `SotifPlausibilityGate.cpp` | The counter stops at the number that lifts the restriction. A further count changes nothing |

In a second run, comparisons were inverted or moved by one, logical operators exchanged, constants and
truth values changed, and statements left out, 238 changes in total. The tests found 234 of them. The
other four have no effect on the result:

| Change | Reason |
|---|---|
| `consecutiveAccepts_ <= config_.recoveryAcceptCount` in `SotifPlausibilityGate.cpp` | As above |
| `nowMs` begins with 1 in `SotifGateEventHandler()` | The clock replaces the value. Without a time, the event is rejected for its length |
| `UnpackFrame()` accepts a frame of a wrong length | The message is then empty, and `V2xTrustVerifier` refuses an empty message with the same reason |
| `message_s >= now_s` in `CheckAge()` | Within the same second both branches give the same result |

## Scope

The figures are those of the host. CI also compiles the modules for the Cortex-A53 and the Cortex-M7 and
limits their stack frames to 1,024 bytes. The vehicle programme measures the coverage of its integration
on its processor, and qualifies the compiler and gcov for this use (ISO 26262-8, clause 11).
