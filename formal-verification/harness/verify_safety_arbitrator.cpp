// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        verify_safety_arbitrator.cpp
 * @brief       Exhaustive check of the degradation matrix of SafetyArbitrator
 *              (vehicle-soa-gateway).
 *
 *              Without a mandatory domain the state that the arbitrator commands is a
 *              function of the failed sensor domains, the request of an external monitor
 *              and the integrity flag. The harness runs the compiled class through its
 *              public interface for every combination of the seven domains and of the
 *              seven states that can be requested, 128 x 7 = 896 runs, and compares the
 *              result with a table written from the documentation of the class.
 *
 *              Properties, see docs/FINDINGS.md:
 *                P1  state = most severe matching row of the documented matrix
 *                P2  state = max(P1, request)
 *                P3  one more failed domain never gives a less severe state
 *                P4  V2X and ultrasonic faults do not change the state (F-01)
 *                P5  a degraded domain does not change the state (F-04)
 *                P6  no fault and no request leads to the emergency stop; an integrity
 *                    violation does so from every state and cannot be released (F-03)
 *                P7  every change of the state is one command in the ring buffer, with
 *                    the commanded state in it
 *
 * @project     sotif-plausibility-gate, formal-verification
 * @standards   AUTOSAR C++14, ISO 26262
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "IpcBridge.hpp"
#include "SafetyArbitrator.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>

using namespace norxs::soa;

namespace {

constexpr std::uint32_t kMasks{1U << kNumSensorDomains}; // 128
constexpr std::uint32_t kRequests{7U};                   // kFullOperation to kMinimalRiskCondition

int g_failures{0};

void Expect(bool condition, char const* property, std::uint32_t mask, std::uint32_t detail) {
    if (!condition) {
        ++g_failures;
        (void)std::printf("FAIL %s: failed domains 0x%02X, detail %u\n", property,
                          static_cast<unsigned>(mask), static_cast<unsigned>(detail));
    }
}

std::uint32_t Severity(SafeState s) {
    return static_cast<std::uint32_t>(s); // The order of the enumeration is the severity
}

/// One row of the matrix in the documentation of the class.
struct Row {
    std::uint32_t domains; // All of them have failed
    SafeState     state;
};

constexpr std::uint32_t Bit(SensorDomain d) {
    return 1U << static_cast<std::uint32_t>(d);
}

constexpr std::array<Row, 6U> kMatrix{{
    { Bit(SensorDomain::kLidar), SafeState::kRadarCameraFallback },
    { Bit(SensorDomain::kRadar), SafeState::kLidarCameraFallback },
    { Bit(SensorDomain::kCamera), SafeState::kLidarRadarFallback },
    { Bit(SensorDomain::kGnss), SafeState::kDeadReckoningMode },
    { Bit(SensorDomain::kImu), SafeState::kReducedDynamics },
    { Bit(SensorDomain::kLidar) | Bit(SensorDomain::kRadar), SafeState::kMinimalRiskCondition },
}};

SafeState Documented(std::uint32_t mask) {
    SafeState result = SafeState::kFullOperation;
    for (Row const& row : kMatrix) {
        if (((mask & row.domains) == row.domains) && (Severity(row.state) > Severity(result))) {
            result = row.state;
        }
    }
    return result;
}

/// A new arbitrator for every run, so that no state is carried over.
struct Run {
    IpcRingBuffer    ring{};
    IpcBridge        ipc{ &ring };
    SafetyArbitrator arbitrator{ &ipc };
    bool             ready{ false };

    Run() {
        ready = ipc.Init().ok && arbitrator.Init(0x00U).ok; // No mandatory domain
    }

    void Report(std::uint32_t mask, SensorHealth health) {
        for (std::uint32_t i = 0U; i < kNumSensorDomains; ++i) {
            SensorFaultEvent ev{};
            ev.domain = static_cast<SensorDomain>(i);
            ev.health = (((mask >> i) & 1U) != 0U) ? health : SensorHealth::kNominal;
            ready     = arbitrator.IngestFault(ev).ok && ready;
        }
    }

    SafeState Cycle() {
        ready = arbitrator.Arbitrate().ok && ready;
        return arbitrator.GetCurrentState();
    }
};

SafeState Commanded(std::uint32_t mask) {
    Run run;
    run.Report(mask, SensorHealth::kFailed);
    SafeState const state = run.Cycle();
    Expect(run.ready, "run", mask, 0U);
    return state;
}

} // namespace

int main() {
    std::array<SafeState, kMasks> state{};
    std::uint32_t runs  = 0U;
    std::uint32_t pairs = 0U;

    for (std::uint32_t mask = 0U; mask < kMasks; ++mask) {
        state[mask] = Commanded(mask);
        Expect(state[mask] == Documented(mask), "P1", mask, Severity(state[mask]));
        Expect(state[mask] != SafeState::kEmergencyStop, "P6", mask, 0U);

        std::uint32_t const relevant = mask & ~(Bit(SensorDomain::kV2X) | Bit(SensorDomain::kUss));
        Expect(state[mask] == state[relevant], "P4", mask, Severity(state[mask]));

        Run degraded;
        degraded.Report(mask, SensorHealth::kDegraded);
        Expect(degraded.Cycle() == SafeState::kFullOperation, "P5", mask, 0U);

        for (std::uint32_t r = 0U; r < kRequests; ++r) {
            ++runs;
            Run run;
            run.Report(mask, SensorHealth::kFailed);
            Expect(run.arbitrator.RequestMinimumState(static_cast<SafeState>(r)).ok, "P2", mask, r);
            SafeState const with = run.Cycle();
            Expect(Severity(with) == std::max(Severity(Documented(mask)), r), "P2", mask, r);
            Expect(with != SafeState::kEmergencyStop, "P6", mask, r);

            std::uint32_t const commands = (with == SafeState::kFullOperation) ? 0U : 1U;
            Expect(run.ring.head == commands, "P7", mask, run.ring.head);
            if (commands == 1U) {
                Expect(run.ring.slots[0U].payload[4U] == static_cast<std::uint8_t>(with), "P7", mask, r);
                Expect(IpcBridge::VerifyE2e(run.ring.slots[0U], 0U).ok, "P7", mask, r);
            }

            Expect(run.arbitrator.ReportIntegrityViolation().ok, "P6", mask, r);
            Expect(run.Cycle() == SafeState::kEmergencyStop, "P6", mask, r);
            run.Report(0U, SensorHealth::kFailed);
            Expect(run.arbitrator.RequestMinimumState(SafeState::kFullOperation).ok, "P6", mask, r);
            Expect(run.Cycle() == SafeState::kEmergencyStop, "P6", mask, r);
            Expect(run.ready, "run", mask, r);
        }
    }

    // P3 for every pair of a set of failed domains and a larger one that contains it
    for (std::uint32_t small = 0U; small < kMasks; ++small) {
        for (std::uint32_t large = 0U; large < kMasks; ++large) {
            if ((small != large) && ((small & large) == small)) {
                ++pairs;
                Expect(Severity(state[large]) >= Severity(state[small]), "P3", large, small);
            }
        }
    }

    (void)std::printf("%u combinations of failed domains, %u runs with a request, %u pairs, %d failures\n",
                      static_cast<unsigned>(kMasks), static_cast<unsigned>(runs),
                      static_cast<unsigned>(pairs), g_failures);
    return (g_failures == 0) ? 0 : 1;
}
