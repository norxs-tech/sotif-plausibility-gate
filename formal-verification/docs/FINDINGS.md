# Findings: Safety Arbitrator

**Subject:** `SafetyArbitrator` of autosar-soa-gateway, copy in `vendor/` (version 2.1.0)
**Method:** enumeration of all combinations of failed domains and external requests, see
[README.md](../README.md)
**Date:** 2026-12-22

| ID | Finding | Status |
|---|---|---|
| F-01 | V2X and ultrasonic faults have no influence on the state | Confirmed, intended |
| F-02 | A second failed sensor could lead to a less severe state | Corrected in autosar-soa-gateway |
| F-03 | The emergency stop could not be reached | Corrected in autosar-soa-gateway 2.0.0 |
| F-04 | A degraded domain has no influence on the state | Confirmed, decision of the project |

---

## F-01: V2X and ultrasonic faults have no influence

The fallback table uses lidar, radar, camera, GNSS and IMU. The state is the same with and
without a fault of `kV2X` or `kUss`, for all 128 sets of failed domains (property P4). The
documentation of the class marks V2X as reserved for future use. A vehicle that relies on
ultrasonic sensors for a function, for example parking, needs a row for them.

## F-02: Severity was not monotonic

**What happened.** The function evaluated the rows of the fallback table in a fixed order
and returned at the first match. If lidar and camera failed together, the row for the
lidar matched first and gave `kRadarCameraFallback`: a fallback to the camera, which had
failed too. The row for the camera, which is more severe, was not reached.

| Failed domains | State | With one more failed domain | State |
|---|---|---|---|
| Camera | `kLidarRadarFallback` (3) | Camera and lidar | `kRadarCameraFallback` (1) |
| GNSS | `kDeadReckoningMode` (4) | GNSS and lidar | `kRadarCameraFallback` (1) |

Of the 211 pairs of sets of the five evaluated domains, 43 violated the property that an
additional fault must not lead to a less severe state. The speed and deceleration limits of
the command follow from the state, so the vehicle would have had wider limits than one of
its faults allowed.

**Correction.** The function evaluates every row and takes the most severe match. The
state changed for 17 of the 32 sets of the five domains, each time to a more severe one.
The property now holds for all 2,059 pairs of sets of the seven domains (P3), and the
result equals the table for every set (P1).

**Open for a vehicle project.** The correction guarantees that a combination is treated at
least as severely as its worst single fault. Whether camera and lidar together call for a
minimal risk condition, as lidar and radar do, is a result of the hazard analysis.

## F-03: The emergency stop could not be reached

The documentation named E2E errors and internal invariants as triggers for
`kEmergencyStop`, and no code led to that state. Version 2.0.0 of autosar-soa-gateway has
`ReportIntegrityViolation()` for it. The harness confirms that the stop comes from an
integrity violation only, that it is reached from every one of the 896 combinations, and
that a later request or a recovered sensor does not release it (P6).

## F-04: A degraded domain has no influence

Only `SensorHealth::kFailed` marks a domain as failed. With `kDegraded` the state stays
the same (P5). This avoids a reaction to short disturbances, and it also means that a
domain can stay degraded without any restriction. An external monitor can request a
minimum state in this case (`RequestMinimumState()`). Which of the two a vehicle needs
depends on what its sensor drivers report as degraded.
