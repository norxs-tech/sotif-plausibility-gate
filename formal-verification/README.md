# formal-verification

A harness that runs `SafetyArbitrator` of autosar-soa-gateway through every combination of
its discrete inputs and checks seven properties. It links the source files of the
arbitrator and uses their public interface; there is no separate model that could differ
from the code.

## Method

Without a mandatory domain, the state that the arbitrator requires depends on two inputs:
the set of failed sensor domains (7 domains, 128 sets) and the minimum state that an
external monitor requests (7 values). The harness runs all 896 combinations, each with a new arbitrator. For this
function an enumeration covers the complete input space, so sampling or a model checker
would add nothing.

| | Property |
|---|---|
| P1 | Without a request, the state is the one of the documented fallback table |
| P2 | With a request, the state is the more severe of table and request |
| P3 | An additional failed domain never leads to a less severe state (2,059 pairs of sets) |
| P4 | V2X and ultrasonic domains have no influence (finding F-01) |
| P5 | A degraded domain has no influence (finding F-04) |
| P6 | An emergency stop comes from an integrity violation only, and stays (finding F-03) |
| P7 | Every change of state gives exactly one command, with a valid E2E header |

The findings are in [docs/FINDINGS.md](docs/FINDINGS.md).

## Outside the enumeration

- Behaviour over time: the threshold for repeated faults of a mandatory domain, the
  timeout of silent domains and the repetition of an undelivered command. These are
  covered by the unit tests of autosar-soa-gateway.
- Whether the fallback table is right for a vehicle. That is a result of its hazard
  analysis.
- `SwcSafetyArbitrator` on the Cortex-M7 (repository safety-supervisor).

## Run

```bash
cmake -B build -G Ninja && cmake --build build --target verify_arbitrator
ctest --test-dir build -R verify_arbitrator --output-on-failure
```

Exit code 0 means that all properties hold.
