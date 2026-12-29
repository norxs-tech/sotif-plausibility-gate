// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_SotifGateThreads.cpp
 * @brief       The gate between threads that run at the same time: the main safety loop
 *              checks candidates and runs the arbitrator, diagnostic tasks read the
 *              counters, the reason and the state, and another thread reports faults.
 *
 *              CI runs the test on x86_64 and on aarch64, whose processors reorder memory
 *              accesses in different ways, and on both of them with ThreadSanitizer.
 * @project     sotif-plausibility-gate
 * @standards   AUTOSAR C++14, ISO 21448 (SOTIF), ISO 26262-6
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "Check.hpp"
#include "norxs/SotifPlausibilityGate.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <thread>
#include <utility>

using namespace norxs::soa;
using namespace norxs::sotif;

namespace {

constexpr std::uint32_t kReadings{100000U}; ///< Rounds of a diagnostic task
constexpr std::uint32_t kSteps{20000U};     ///< Rounds of the thread that waits for the main loop

/// Runs functions at the same time, each in its own thread, and waits for all of them.
template <typename... Functions>
void InParallel(Functions&&... functions) {
    std::array<std::thread, sizeof...(Functions)> threads{{
        std::thread(std::forward<Functions>(functions))...}};
    for (std::thread& thread : threads) {
        thread.join();
    }
}

/// Waits until the main loop has begun and finished this number of cycles since the call. It sees
/// in these cycles what the caller has written before: the main loop adds to the value that the
/// addition of zero has written.
void WaitForCycles(std::atomic<std::uint32_t>& cycles, std::uint32_t complete) {
    std::uint32_t const before = cycles.fetch_add(0U);
    for (std::uint32_t i = 0U; (cycles.load() - before) <= complete; ++i) {
        if (i > 1000U) {
            std::this_thread::yield();
        }
    }
}

/// The objects of the main safety loop and its time, 10 ms per cycle.
struct MainLoop {
    IpcRingBuffer         ring{};
    IpcBridge             ipc{ &ring };
    SafetyArbitrator      arbitrator{ &ipc };
    SotifPlausibilityGate gate{ &arbitrator };
    std::uint32_t         nowMs{ 1000U };
    std::uint32_t         sequence{ 0U };

    MainLoop() {
        CHECK(ipc.Init().ok);
        CHECK(arbitrator.Init(0x00U).ok);
        CHECK(gate.Init(SotifPlausibilityConfig{}).ok);
    }

    /// The next candidate arrives. Returns true if the gate accepts it.
    bool Evaluate(bool plausible) {
        nowMs += 10U;
        PerceptionCandidateEvent c{};
        c.primaryConfidence   = plausible ? 0.9F : 0.1F;
        c.secondaryConfidence = 0.9F;
        c.timestampMs         = nowMs;
        c.sequenceNum         = ++sequence;
        return gate.Evaluate(c, nowMs).ok;
    }

    /// The end of a cycle. The part of the safety core is here: it takes the command.
    bool Arbitrate() {
        bool const ok = arbitrator.Arbitrate().ok;
        ring.tail     = ring.head;
        return ok;
    }
};

// ---------------------------------------------------------------------------
// Counters and reason
// ---------------------------------------------------------------------------

using Counters = std::array<std::uint32_t, 2U + kNumRejectReasons>;

Counters ReadCounters(SotifPlausibilityGate const& gate) {
    Counters values{};
    values[0U] = gate.GetAcceptCount();
    values[1U] = gate.GetRejectCount();
    for (std::size_t i = 0U; i < kNumRejectReasons; ++i) {
        values[2U + i] = gate.GetReasonCount(static_cast<SotifRejectReason>(i));
    }
    return values;
}

void CountersAreReadWhileCandidatesArrive() {
    MainLoop loop;

    // The main loop goes on until each task has read all values often enough.
    std::array<std::atomic<std::uint32_t>, 2U> readings{};
    std::array<std::uint32_t, 2U>              wrong{};
    auto const diagnosticTask = [&](std::size_t task) {
        Counters former{};
        for (std::uint32_t i = 0U; i < kReadings; ++i) {
            Counters const          values = ReadCounters(loop.gate);
            SotifRejectReason const reason = loop.gate.GetLastRejectReason();
            bool right = (reason == SotifRejectReason::kNone) ||
                         (reason == SotifRejectReason::kLowConfidence) ||
                         (reason == SotifRejectReason::kNoInput);
            for (std::size_t k = 0U; k < values.size(); ++k) {
                right = right && (values[k] >= former[k]); // A counter never goes back
            }
            wrong[task] += right ? 0U : 1U;
            former = values;
            readings[task].fetch_add(1U);
        }
    };

    std::uint32_t rounds{ 0U };
    std::uint32_t wrongAnswers{ 0U };
    InParallel(
        [&] {
            while ((readings[0U].load() < kReadings) || (readings[1U].load() < kReadings)) {
                bool right = loop.Evaluate(true) && loop.Evaluate(true) && (!loop.Evaluate(false));
                loop.nowMs += kSensorTimeoutMs + 1U; // The candidates stop
                right = right && (loop.gate.Supervise(loop.nowMs).error == ErrorCode::kTimeout);
                wrongAnswers += right ? 0U : 1U;
                ++rounds;
            }
        },
        [&] { diagnosticTask(0U); },
        [&] { diagnosticTask(1U); });

    CHECK(wrongAnswers == 0U);
    CHECK((wrong[0U] == 0U) && (wrong[1U] == 0U));

    // Nothing is lost. The order is accepted, rejected, then the reasons 0 to 7.
    Counters const expected{ { 2U * rounds, rounds, 2U * rounds, 0U, 0U, 0U, 0U, rounds, 0U, rounds } };
    CHECK(ReadCounters(loop.gate) == expected);
}

// ---------------------------------------------------------------------------
// Request of the gate and reports of another thread
// ---------------------------------------------------------------------------

void RequestsAndReportsAreCombined() {
    MainLoop loop;

    std::atomic<bool>          running{ true };
    std::atomic<bool>          plausible{ true };
    std::atomic<std::uint32_t> cycles{ 0U };
    std::uint32_t              wrongCycles{ 0U };
    std::uint32_t              wrongStates{ 0U };

    auto const report = [&](SensorHealth health) {
        for (SensorDomain const domain : { SensorDomain::kLidar, SensorDomain::kRadar }) {
            SensorFaultEvent fault{};
            fault.domain = domain;
            fault.health = health;
            wrongStates += loop.arbitrator.IngestFault(fault).ok ? 0U : 1U;
        }
    };
    auto const expect = [&](bool restricting, SafeState state) {
        bool const right = (loop.gate.IsRestricting() == restricting) &&
                           (loop.arbitrator.GetCurrentState() == state);
        wrongStates += right ? 0U : 1U;
    };

    InParallel(
        [&] {
            while (running.load()) {
                bool const expected = plausible.load();
                bool const done     = (loop.Evaluate(expected) == expected) &&
                                  loop.gate.Supervise(loop.nowMs).ok && loop.Arbitrate();
                // In no cycle is the state milder than the request, whatever is reported.
                SafeState const least = loop.gate.IsRestricting() ? SafeState::kReducedDynamics
                                                                  : SafeState::kFullOperation;
                bool const right = done && (loop.arbitrator.GetCurrentState() >= least);
                wrongCycles += right ? 0U : 1U;
                if ((cycles.fetch_add(1U) % 16U) == 0U) {
                    std::this_thread::yield(); // The other thread can need this processor
                }
            }
        },
        [&] {
            // A change is in force after the next complete cycle, the end of the request after three
            // accepted candidates. The reports arrive while the request changes.
            for (std::uint32_t i = 0U; i < kSteps; ++i) {
                plausible.store(false);
                report(SensorHealth::kFailed);
                WaitForCycles(cycles, 1U);
                expect(true, SafeState::kMinimalRiskCondition);
                plausible.store(true);
                WaitForCycles(cycles, 3U);
                expect(false, SafeState::kMinimalRiskCondition);
                plausible.store(false);
                report(SensorHealth::kNominal);
                WaitForCycles(cycles, 1U);
                expect(true, SafeState::kReducedDynamics);
                plausible.store(true);
                WaitForCycles(cycles, 3U);
                expect(false, SafeState::kFullOperation);
            }
            running.store(false);
        });

    CHECK(wrongCycles == 0U);
    CHECK(wrongStates == 0U);
}

} // namespace

int main() {
    int testsPassed = 0;
    RUN(CountersAreReadWhileCandidatesArrive);
    RUN(RequestsAndReportsAreCombined);
    (void)std::printf("%d tests passed\n", testsPassed);
    return 0;
}
