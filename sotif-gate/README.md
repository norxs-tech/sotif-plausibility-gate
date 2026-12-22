# sotif-gate

`SotifPlausibilityGate` checks the driving-command candidates of a perception function
before they are used.

`SafetyArbitrator` of autosar-soa-gateway reacts to failed sensor domains and checks
commands against fixed physical limits. ISO 21448 (SOTIF) is about a different case: every
sensor domain is healthy, every value is within its limits, and the output is wrong
because of an insufficiency of the function. The gate covers a part of that case with
checks that can be decided without a learned component.

## Checks

| Check | Rejects a candidate when |
|---|---|
| Values | a field is not finite, a confidence is outside 0 to 1, or the drift is negative |
| Age | it is older than `maxInputAgeMs`, or its timestamp is in the future |
| Order | its sequence number is repeated or older, or its timestamp is older, than that of the last accepted candidate |
| Confidence | one of the two estimates is below `minConfidence` |
| Agreement | the two estimates differ by more than `maxConfidenceDisagreement` |
| Calibration | the drift is above `maxCalibrationDrift` |
| Presence | no candidate has arrived for longer than `maxCandidateGapMs` |

`GetLastRejectReason()` and `GetReasonCount()` give the reason and the number of
rejections for each reason.

## Reaction

An accepted candidate goes to the `AcceptedHandler`. After a rejection, or when candidates
stop, the gate calls `SafetyArbitrator::RequestMinimumState()` with `requiredState`
(default: reduced dynamics). It withdraws the request after `recoveryAcceptCount` accepted
candidates in a row.

The arbitrator commands the more severe of two states: the one that the sensor domains
require and the one that the gate requests. The gate can therefore restrict the vehicle,
and it cannot weaken a minimal risk condition or an emergency stop. It never sends a
command itself, which keeps the command counter of the IPC channel in one place.

## Replay and restart

Only an accepted candidate moves the reference for the order check. A forged or damaged
candidate with a high sequence number can cause a rejection and cannot block the ones that
follow. When the last accepted candidate is older than `maxInputAgeMs`, the reference
expires, so a source that restarts with sequence number 0 is accepted again; an old copy
is still refused because of its age.

## Use

```cpp
norxs::soa::SafetyArbitrator          arbitrator{&ipcBridge};
norxs::sotif::SotifPlausibilityGate   gate{&arbitrator};
norxs::sotif::SotifPlausibilityConfig config{};   // set the limits of the project

if (!gate.Init(config, &OnAcceptedCandidate).ok) { /* do not start */ }

norxs::sotif::SetGlobalSotifGate(&gate);
// Subscribe norxs::sotif::SotifGateEventHandler to the perception service.

// In every arbitration cycle, in this order:
//   services.ProcessEvents();
//   gate.Supervise(nowMs);
//   arbitrator.Arbitrate();
```

The payload of the event has 32 bytes, little endian, in the order of the fields of
`PerceptionCandidateEvent`. A payload of another length counts as a rejected candidate.

## Limits of the configuration

The default values are examples. A project derives them from its triggering conditions, the
operational design domain and recorded data (ISO 21448), and it needs a second confidence
estimate that is independent of the first.
