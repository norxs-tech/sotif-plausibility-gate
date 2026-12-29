// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_SotifPlausibilityGate.cpp
 * @brief       Tests of the plausibility gate together with SafetyArbitrator and
 *              IpcBridge of vehicle-soa-gateway.
 * @project     sotif-plausibility-gate
 * @standards   AUTOSAR C++14, ISO 21448 (SOTIF)
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "Check.hpp"
#include "TestClock.hpp"
#include "norxs/SotifPlausibilityGate.hpp"

#include <cstring>
#include <limits>

using namespace norxs::soa;
using namespace norxs::sotif;
using namespace testing_support;

namespace {

std::uint32_t            g_handlerCalls{ 0U };
PerceptionCandidateEvent g_accepted{}; ///< Argument of the last call

void OnAccepted(PerceptionCandidateEvent const& c) {
    ++g_handlerCalls;
    g_accepted = c;
}

/// Gate, arbitrator and bridge on a ring buffer in host memory.
struct Setup {
    IpcRingBuffer         ring{};
    IpcBridge             ipc{ &ring };
    SafetyArbitrator      arbitrator{ &ipc };
    SotifPlausibilityGate gate{ &arbitrator };

    explicit Setup(SotifPlausibilityConfig const& config = SotifPlausibilityConfig{}) {
        g_handlerCalls = 0U;
        g_accepted     = PerceptionCandidateEvent{};
        CHECK(ipc.Init().ok);
        CHECK(arbitrator.Init(0x00U).ok);
        CHECK(gate.Init(config, &OnAccepted).ok);
    }

    SafeState Cycle() {
        CHECK(arbitrator.Arbitrate().ok);
        return arbitrator.GetCurrentState();
    }

    void Fail(SensorDomain domain) {
        CHECK(arbitrator.InjectFault(domain, SensorHealth::kFailed, 0xE001U).ok);
    }
};

PerceptionCandidateEvent Candidate(std::uint32_t sequence, std::uint32_t timestampMs) {
    PerceptionCandidateEvent c{};
    c.lateralAccelMps2       = 1.0F;
    c.longitudinalDecelMps2  = 1.0F;
    c.steeringAngleDeg       = 5.0F;
    c.primaryConfidence      = 0.90F;
    c.secondaryConfidence    = 0.88F;
    c.calibrationDriftMetric = 0.01F;
    c.timestampMs            = timestampMs;
    c.sequenceNum            = sequence;
    return c;
}

void PutU32Le(std::uint32_t v, std::uint8_t* p) {
    for (std::uint32_t i = 0U; i < 4U; ++i) {
        p[i] = static_cast<std::uint8_t>((v >> (8U * i)) & 0xFFU);
    }
}

void PutF32Le(float v, std::uint8_t* p) {
    std::uint32_t bits = 0U;
    std::memcpy(&bits, &v, sizeof(bits));
    PutU32Le(bits, p);
}

SoaEvent Encode(PerceptionCandidateEvent const& c) {
    SoaEvent ev{};
    ev.payloadLen = kCandidatePayloadBytes;
    PutF32Le(c.lateralAccelMps2, &ev.payload[0U]);
    PutF32Le(c.longitudinalDecelMps2, &ev.payload[4U]);
    PutF32Le(c.steeringAngleDeg, &ev.payload[8U]);
    PutF32Le(c.primaryConfidence, &ev.payload[12U]);
    PutF32Le(c.secondaryConfidence, &ev.payload[16U]);
    PutF32Le(c.calibrationDriftMetric, &ev.payload[20U]);
    PutU32Le(c.timestampMs, &ev.payload[24U]);
    PutU32Le(c.sequenceNum, &ev.payload[28U]);
    return ev;
}

void ExpectReject(Setup& s, PerceptionCandidateEvent const& c, std::uint32_t nowMs, SotifRejectReason reason) {
    std::uint32_t const accepted = s.gate.GetAcceptCount();
    std::uint32_t const calls    = g_handlerCalls;
    VoidResult const    result   = s.gate.Evaluate(c, nowMs);
    CHECK(!result.ok);
    CHECK(result.error == ErrorCode::kInvalidArgument);
    CHECK(s.gate.GetLastRejectReason() == reason);
    CHECK(s.gate.GetReasonCount(reason) > 0U);
    CHECK(s.gate.GetAcceptCount() == accepted);
    CHECK(g_handlerCalls == calls);
    CHECK(s.gate.IsRestricting());
}

// ---------------------------------------------------------------------------
// Checks of a candidate
// ---------------------------------------------------------------------------

void AcceptedCandidateReachesTheHandler() {
    Setup s;
    CHECK(s.gate.Evaluate(Candidate(7U, 1000U), 1020U).ok);
    CHECK(s.gate.GetLastRejectReason() == SotifRejectReason::kNone);
    CHECK(s.gate.GetAcceptCount() == 1U);
    CHECK(s.gate.GetReasonCount(SotifRejectReason::kNone) == 1U);
    CHECK(g_handlerCalls == 1U);
    CHECK(g_accepted.sequenceNum == 7U);
    CHECK(!s.gate.IsRestricting());
    CHECK(s.Cycle() == SafeState::kFullOperation);
}

void GateWorksWithoutAHandler() {
    Setup s;
    CHECK(s.gate.Init(SotifPlausibilityConfig{}).ok); // The caller uses the result
    CHECK(s.gate.Evaluate(Candidate(1U, 1000U), 1010U).ok);
    CHECK(s.gate.GetAcceptCount() == 1U);
    CHECK(g_handlerCalls == 0U);
}

void EstimatesThatDisagreeAreRejected() {
    Setup s;
    PerceptionCandidateEvent c = Candidate(1U, 1000U);
    c.primaryConfidence   = 0.95F; // Both above 0.60, difference 0.30 above 0.25
    c.secondaryConfidence = 0.65F;
    ExpectReject(s, c, 1020U, SotifRejectReason::kCrossEstimateDisagreement);
}

void OneLowEstimateIsEnoughForARejection() {
    Setup s;
    PerceptionCandidateEvent c = Candidate(1U, 1000U);
    c.primaryConfidence   = 0.62F;
    c.secondaryConfidence = 0.58F; // Difference 0.04, below its limit
    ExpectReject(s, c, 1020U, SotifRejectReason::kLowConfidence);
    c.primaryConfidence   = 0.58F;
    c.secondaryConfidence = 0.62F;
    ExpectReject(s, c, 1020U, SotifRejectReason::kLowConfidence);
}

void CalibrationDriftIsRejected() {
    Setup s;
    PerceptionCandidateEvent c = Candidate(1U, 1000U);
    c.calibrationDriftMetric = 0.16F;
    ExpectReject(s, c, 1020U, SotifRejectReason::kCalibrationDrift);
}

void EveryFieldIsCheckedForFiniteValues() {
    float const bad[] = { std::numeric_limits<float>::quiet_NaN(),
                          std::numeric_limits<float>::infinity(),
                          -std::numeric_limits<float>::infinity() };
    float PerceptionCandidateEvent::* const fields[] = {
        &PerceptionCandidateEvent::lateralAccelMps2,    &PerceptionCandidateEvent::longitudinalDecelMps2,
        &PerceptionCandidateEvent::steeringAngleDeg,    &PerceptionCandidateEvent::primaryConfidence,
        &PerceptionCandidateEvent::secondaryConfidence, &PerceptionCandidateEvent::calibrationDriftMetric };
    Setup s;
    for (auto const field : fields) {
        for (float const value : bad) {
            PerceptionCandidateEvent c = Candidate(1U, 1000U);
            c.*field = value;
            ExpectReject(s, c, 1020U, SotifRejectReason::kInvalidInput);
        }
    }
    CHECK(s.gate.GetReasonCount(SotifRejectReason::kInvalidInput) == 18U);
}

void ValuesOutsideTheirRangeAreRejected() {
    Setup s;
    PerceptionCandidateEvent c = Candidate(1U, 1000U);
    c.primaryConfidence = 1.01F;
    ExpectReject(s, c, 1020U, SotifRejectReason::kInvalidInput);
    c = Candidate(1U, 1000U);
    c.secondaryConfidence = -0.01F;
    ExpectReject(s, c, 1020U, SotifRejectReason::kInvalidInput);
    c = Candidate(1U, 1000U);
    c.calibrationDriftMetric = -0.01F;
    ExpectReject(s, c, 1020U, SotifRejectReason::kInvalidInput);
}

void ValuesAtTheirLimitsAreAccepted() {
    Setup s;
    PerceptionCandidateEvent c = Candidate(1U, 1000U);
    c.primaryConfidence = 0.60F; // minConfidence
    c.secondaryConfidence = 0.60F;
    CHECK(s.gate.Evaluate(c, 1000U).ok);
    c = Candidate(2U, 1001U);
    c.primaryConfidence = 1.0F; // Largest value, difference 0.25
    c.secondaryConfidence = 0.75F;
    CHECK(s.gate.Evaluate(c, 1001U).ok);
    c = Candidate(3U, 1002U);
    c.primaryConfidence = 0.75F;
    c.secondaryConfidence = 1.0F;
    CHECK(s.gate.Evaluate(c, 1002U).ok);
    c = Candidate(4U, 1003U);
    c.calibrationDriftMetric = 0.15F; // maxCalibrationDrift
    CHECK(s.gate.Evaluate(c, 1003U).ok);
    c = Candidate(5U, 1004U);
    c.calibrationDriftMetric = 0.0F;
    CHECK(s.gate.Evaluate(c, 1004U).ok);

    SotifPlausibilityConfig config{};
    config.minConfidence = 0.0F;
    CHECK(s.gate.Init(config).ok);
    c = Candidate(6U, 1005U);
    c.primaryConfidence = 0.0F;
    c.secondaryConfidence = 0.0F;
    CHECK(s.gate.Evaluate(c, 1005U).ok);
}

// ---------------------------------------------------------------------------
// Time and sequence
// ---------------------------------------------------------------------------

void AgeLimitIsInclusive() {
    Setup s;
    CHECK(s.gate.Evaluate(Candidate(1U, 1000U), 1040U).ok);
    ExpectReject(s, Candidate(2U, 1001U), 1042U, SotifRejectReason::kStaleInput);
}

void TimestampInTheFutureIsRejected() {
    Setup s;
    ExpectReject(s, Candidate(1U, 1001U), 1000U, SotifRejectReason::kInvalidInput);
    // The largest age is half of the range of the time, one more is in the future
    SotifPlausibilityConfig config{};
    config.maxInputAgeMs = 0x7FFFFFFFU;
    CHECK(s.gate.Init(config).ok);
    ExpectReject(s, Candidate(1U, 0U), 0x80000000U, SotifRejectReason::kInvalidInput);
    CHECK(s.gate.Evaluate(Candidate(1U, 0U), 0x7FFFFFFFU).ok);
}

void ReplayAndReorderingAreRejected() {
    Setup s;
    CHECK(s.gate.Evaluate(Candidate(10U, 1000U), 1010U).ok);
    ExpectReject(s, Candidate(10U, 1000U), 1011U, SotifRejectReason::kSequenceAnomaly); // The same again
    ExpectReject(s, Candidate(9U, 1005U), 1012U, SotifRejectReason::kSequenceAnomaly);  // Older number
    ExpectReject(s, Candidate(11U, 999U), 1013U, SotifRejectReason::kSequenceAnomaly);  // Older time
    CHECK(s.gate.Evaluate(Candidate(11U, 1010U), 1014U).ok);
    // The guard ends when the last accepted candidate is older than 40 ms
    ExpectReject(s, Candidate(11U, 1050U), 1050U, SotifRejectReason::kSequenceAnomaly);
    CHECK(s.gate.Evaluate(Candidate(11U, 1051U), 1051U).ok);
}

void LargestStepOfSequenceAndTime() {
    SotifPlausibilityConfig config{};
    config.maxInputAgeMs = 0x7FFFFFFFU;
    Setup s(config);
    CHECK(s.gate.Evaluate(Candidate(5U, 0U), 0U).ok);
    ExpectReject(s, Candidate(0x80000005U, 1U), 1U, SotifRejectReason::kSequenceAnomaly);
    CHECK(s.gate.Evaluate(Candidate(0x80000004U, 0x7FFFFFFFU), 0x7FFFFFFFU).ok);
}

void ReplayAfterTheWindowIsStale() {
    Setup s;
    CHECK(s.gate.Evaluate(Candidate(10U, 1000U), 1010U).ok);
    ExpectReject(s, Candidate(10U, 1000U), 1041U, SotifRejectReason::kStaleInput);
}

void RestartedSourceIsAcceptedAgain() {
    Setup s;
    CHECK(s.gate.Evaluate(Candidate(50000U, 1000U), 1010U).ok);
    ExpectReject(s, Candidate(0U, 1020U), 1030U, SotifRejectReason::kSequenceAnomaly);
    CHECK(s.gate.Evaluate(Candidate(1U, 1041U), 1050U).ok); // Last accepted one is older than 40 ms
}

void WrongSequenceNumberDoesNotBlockTheGate() {
    Setup s;
    CHECK(s.gate.Evaluate(Candidate(1U, 1000U), 1010U).ok);
    // A rejected candidate does not move the replay guard, whatever number it has.
    PerceptionCandidateEvent c = Candidate(0x7FFFFFF0U, 1010U);
    c.calibrationDriftMetric = 0.9F;
    ExpectReject(s, c, 1015U, SotifRejectReason::kCalibrationDrift);
    CHECK(s.gate.Evaluate(Candidate(2U, 1020U), 1030U).ok);
    // An accepted one does, for as long as it is fresh.
    CHECK(s.gate.Evaluate(Candidate(0x7FFFFFF0U, 1030U), 1035U).ok);
    ExpectReject(s, Candidate(3U, 1040U), 1045U, SotifRejectReason::kSequenceAnomaly);
    CHECK(s.gate.Evaluate(Candidate(4U, 1072U), 1075U).ok);
}

void FirstCandidateHasNoPredecessor() {
    // In the first 40 ms of the clock, with a number that would be a repetition of 0
    Setup s;
    CHECK(s.gate.Evaluate(Candidate(0U, 5U), 10U).ok);
    ExpectReject(s, Candidate(0U, 6U), 11U, SotifRejectReason::kSequenceAnomaly);
    // Init() forgets the last candidate
    CHECK(s.gate.Init(SotifPlausibilityConfig{}).ok);
    CHECK(s.gate.Evaluate(Candidate(0U, 5U), 12U).ok);
}

void SequenceAndTimeMayWrap() {
    Setup s;
    CHECK(s.gate.Evaluate(Candidate(0xFFFFFFFFU, 0xFFFFFFF0U), 0xFFFFFFFAU).ok);
    CHECK(s.gate.Evaluate(Candidate(0U, 0xFFFFFFFCU), 4U).ok);
    CHECK(s.gate.Evaluate(Candidate(1U, 10U), 14U).ok);
    CHECK(s.gate.GetAcceptCount() == 3U);
}

// ---------------------------------------------------------------------------
// Effect on the vehicle state
// ---------------------------------------------------------------------------

void RejectionRestrictsThroughTheArbitrator() {
    Setup s;
    PerceptionCandidateEvent bad = Candidate(1U, 1000U);
    bad.calibrationDriftMetric = 0.9F;
    ExpectReject(s, bad, 1020U, SotifRejectReason::kCalibrationDrift);
    CHECK(s.ring.head == 0U); // The gate has not sent anything itself

    CHECK(s.Cycle() == SafeState::kReducedDynamics);
    CHECK(s.ring.head == 1U); // One command, from the arbitrator
    IpcSlot const& slot = s.ring.slots[0U];
    CHECK(slot.serviceId == 0xFF00U);
    CHECK(slot.eventId == 0xFF01U);
    CHECK(slot.payload[4U] == static_cast<std::uint8_t>(SafeState::kReducedDynamics));
    CHECK(IpcBridge::VerifyE2e(slot, 0U).ok);
}

void RequestIsWithdrawnAfterConsecutiveAccepts() {
    Setup s;
    PerceptionCandidateEvent bad = Candidate(1U, 1000U);
    bad.primaryConfidence = 0.1F;
    ExpectReject(s, bad, 1010U, SotifRejectReason::kLowConfidence);
    CHECK(s.gate.Evaluate(Candidate(2U, 1020U), 1030U).ok);
    CHECK(s.gate.Evaluate(Candidate(3U, 1040U), 1050U).ok);
    CHECK(s.Cycle() == SafeState::kReducedDynamics);
    bad = Candidate(4U, 1060U);
    bad.primaryConfidence = 0.1F;
    ExpectReject(s, bad, 1070U, SotifRejectReason::kLowConfidence); // Starts the count again
    CHECK(s.gate.Evaluate(Candidate(5U, 1080U), 1090U).ok);
    CHECK(s.gate.Evaluate(Candidate(6U, 1100U), 1110U).ok);
    CHECK(s.gate.IsRestricting());
    CHECK(s.gate.Evaluate(Candidate(7U, 1120U), 1130U).ok);
    CHECK(!s.gate.IsRestricting());
    CHECK(s.Cycle() == SafeState::kFullOperation);
}

void RejectionDoesNotWeakenAMoreSevereState() {
    Setup s;
    s.Fail(SensorDomain::kLidar);
    s.Fail(SensorDomain::kRadar);
    CHECK(s.Cycle() == SafeState::kMinimalRiskCondition);
    PerceptionCandidateEvent bad = Candidate(1U, 1000U);
    bad.primaryConfidence = 0.1F;
    ExpectReject(s, bad, 1010U, SotifRejectReason::kLowConfidence);
    CHECK(s.Cycle() == SafeState::kMinimalRiskCondition);
    CHECK(s.ring.head == 1U); // No further command

    CHECK(s.arbitrator.ReportIntegrityViolation().ok);
    CHECK(s.Cycle() == SafeState::kEmergencyStop);
    for (std::uint32_t i = 0U; i < 5U; ++i) {
        CHECK(s.gate.Evaluate(Candidate(10U + i, 1100U + (20U * i)), 1105U + (20U * i)).ok);
        CHECK(s.Cycle() == SafeState::kEmergencyStop);
    }
}

void RequiredStateIsConfigurable() {
    SotifPlausibilityConfig config{};
    config.requiredState = SafeState::kMinimalRiskCondition;
    Setup s(config);
    PerceptionCandidateEvent bad = Candidate(1U, 1000U);
    bad.primaryConfidence = 0.1F;
    ExpectReject(s, bad, 1010U, SotifRejectReason::kLowConfidence);
    CHECK(s.Cycle() == SafeState::kMinimalRiskCondition);
}

// ---------------------------------------------------------------------------
// Supervision of the stream
// ---------------------------------------------------------------------------

void MissingCandidatesRestrict() {
    Setup s;
    CHECK(s.gate.Supervise(5000U).ok); // Starts the time, no candidate so far
    CHECK(s.gate.Supervise(5100U).ok);
    CHECK(s.gate.Supervise(5101U).error == ErrorCode::kTimeout);
    CHECK(s.gate.GetLastRejectReason() == SotifRejectReason::kNoInput);
    CHECK(s.Cycle() == SafeState::kReducedDynamics);
    CHECK(s.gate.Supervise(6000U).error == ErrorCode::kTimeout);
    CHECK(s.gate.GetReasonCount(SotifRejectReason::kNoInput) == 1U); // One gap
    CHECK(s.gate.GetRejectCount() == 0U);

    for (std::uint32_t i = 0U; i < 3U; ++i) {
        CHECK(s.gate.Evaluate(Candidate(i, 6000U + (10U * i)), 6005U + (10U * i)).ok);
        CHECK(s.gate.Supervise(6006U + (10U * i)).ok);
    }
    CHECK(s.Cycle() == SafeState::kFullOperation);
    CHECK(s.gate.Supervise(6200U).error == ErrorCode::kTimeout); // Stops again
    CHECK(s.gate.GetReasonCount(SotifRejectReason::kNoInput) == 2U);
}

void LongSilenceStaysASilence() {
    Setup s;
    CHECK(s.gate.Evaluate(Candidate(1U, 1000U), 1010U).ok);
    CHECK(s.gate.Supervise(1200U).error == ErrorCode::kTimeout);
    CHECK(s.gate.Supervise(1010U).error == ErrorCode::kTimeout); // Time has wrapped once
    CHECK(s.gate.IsRestricting());
}

void EarlierTimeIsNotASilence() {
    Setup s;
    CHECK(s.gate.Evaluate(Candidate(1U, 1000U), 1010U).ok);
    CHECK(s.gate.Supervise(1009U).ok); // Time read before the candidate arrived
    CHECK(s.gate.Supervise(1010U + 0x80000000U).ok); // The same with the largest distance
    CHECK(!s.gate.IsRestricting());
    CHECK(s.gate.Supervise(1010U + 0x7FFFFFFFU).error == ErrorCode::kTimeout);
}

// ---------------------------------------------------------------------------
// Decoding, initialization, adaptor
// ---------------------------------------------------------------------------

void EventIsDecodedLittleEndian() {
    Setup s;
    PerceptionCandidateEvent c = Candidate(0x01020304U, 0x05060708U);
    c.lateralAccelMps2      = -1.5F; // Every field has a value of its own
    c.longitudinalDecelMps2 = 2.5F;
    c.steeringAngleDeg      = -3.5F;
    CHECK(s.gate.IngestSoaEvent(Encode(c), 0x05060708U + 20U).ok);
    CHECK(std::memcmp(&g_accepted, &c, sizeof(c)) == 0);
    PerceptionCandidateEvent bad = Candidate(0x01020305U, 0x05060708U + 10U);
    bad.secondaryConfidence = 0.2F;
    CHECK(!s.gate.IngestSoaEvent(Encode(bad), 0x05060708U + 20U).ok);
    CHECK(s.gate.GetLastRejectReason() == SotifRejectReason::kLowConfidence);
}

void PayloadOfWrongLengthCountsAsRejection() {
    Setup s;
    SoaEvent ev = Encode(Candidate(1U, 1000U));
    ev.payloadLen = 31U;
    CHECK(s.gate.Supervise(1015U).ok);
    CHECK(!s.gate.IngestSoaEvent(ev, 1020U).ok);
    ev.payloadLen = 33U;
    CHECK(!s.gate.IngestSoaEvent(ev, 1020U).ok);
    CHECK(s.gate.GetReasonCount(SotifRejectReason::kInvalidInput) == 2U);
    CHECK(s.Cycle() == SafeState::kReducedDynamics);
    CHECK(s.gate.Supervise(1119U).ok); // Something has arrived: rejected, not silent
    CHECK(s.gate.GetLastRejectReason() == SotifRejectReason::kInvalidInput);
}

void InitRefusesInvalidLimits() {
    float const nan = std::numeric_limits<float>::quiet_NaN();
    Setup s;
    auto const refused = [&s](SotifPlausibilityConfig const& config) {
        return s.gate.Init(config).error == ErrorCode::kInvalidArgument;
    };
    SotifPlausibilityConfig c{};
    for (float const v : { -0.1F, 1.1F, nan }) {
        c = SotifPlausibilityConfig{}; c.maxConfidenceDisagreement = v; CHECK(refused(c));
        c = SotifPlausibilityConfig{}; c.minConfidence = v;             CHECK(refused(c));
    }
    for (float const v : { -0.1F, nan, std::numeric_limits<float>::infinity() }) {
        c = SotifPlausibilityConfig{}; c.maxCalibrationDrift = v;       CHECK(refused(c));
    }
    c = SotifPlausibilityConfig{}; c.maxInputAgeMs = 0x80000000U;       CHECK(refused(c));
    c = SotifPlausibilityConfig{}; c.maxCandidateGapMs = 0x80000000U;   CHECK(refused(c));
    c = SotifPlausibilityConfig{}; c.recoveryAcceptCount = 0U;          CHECK(refused(c));
    c = SotifPlausibilityConfig{}; c.requiredState = SafeState::kFullOperation; CHECK(refused(c));
    c = SotifPlausibilityConfig{}; c.requiredState = SafeState::kEmergencyStop; CHECK(refused(c));
}

void InitAcceptsTheLimitsOfEveryValue() {
    Setup s;
    for (float const v : { 0.0F, 1.0F }) {
        SotifPlausibilityConfig c{};
        c.maxConfidenceDisagreement = v;
        c.minConfidence             = v;
        c.maxCalibrationDrift       = 0.0F;
        c.maxInputAgeMs             = 0x7FFFFFFFU;
        c.maxCandidateGapMs         = 0x7FFFFFFFU;
        c.recoveryAcceptCount       = 1U;
        CHECK(s.gate.Init(c).ok);
    }
}

void InitDuringOperationDoesNotLiftARestriction() {
    Setup s;
    PerceptionCandidateEvent bad = Candidate(1U, 1000U);
    bad.primaryConfidence = 0.1F;
    ExpectReject(s, bad, 1000U, SotifRejectReason::kLowConfidence);
    CHECK(s.gate.Evaluate(Candidate(2U, 1010U), 1010U).ok);
    CHECK(s.gate.Evaluate(Candidate(3U, 1020U), 1020U).ok);
    CHECK(s.gate.Init(SotifPlausibilityConfig{}).ok);
    CHECK(s.gate.Supervise(5000U).ok); // The time without a candidate starts again
    CHECK(s.Cycle() == SafeState::kReducedDynamics);
    CHECK(s.gate.Evaluate(Candidate(4U, 5010U), 5010U).ok);
    CHECK(s.gate.Evaluate(Candidate(5U, 5020U), 5020U).ok);
    CHECK(s.gate.IsRestricting());
    CHECK(s.gate.Evaluate(Candidate(6U, 5030U), 5030U).ok);
    CHECK(!s.gate.IsRestricting());
    CHECK(s.Cycle() == SafeState::kFullOperation);

    CHECK(s.gate.Supervise(5200U).error == ErrorCode::kTimeout); // The same after a silence
    CHECK(s.gate.Init(SotifPlausibilityConfig{}).ok);
    CHECK(s.gate.Supervise(5201U).ok);
    CHECK(s.gate.IsRestricting());
}

void NothingIsAcceptedBeforeInit() {
    SotifPlausibilityGate withoutArbitrator(nullptr);
    CHECK(withoutArbitrator.Init(SotifPlausibilityConfig{}).error == ErrorCode::kNullPointer);
    CHECK(withoutArbitrator.Evaluate(Candidate(1U, 1000U), 1010U).error == ErrorCode::kNotInitialized);

    IpcRingBuffer    ring{};
    IpcBridge        ipc(&ring);
    SafetyArbitrator arbitrator(&ipc);
    CHECK(ipc.Init().ok);
    CHECK(arbitrator.Init(0x00U).ok);
    SotifPlausibilityGate gate(&arbitrator);
    CHECK(gate.Evaluate(Candidate(1U, 1000U), 1010U).error == ErrorCode::kNotInitialized);
    CHECK(gate.IngestSoaEvent(SoaEvent{}, 1010U).error == ErrorCode::kNotInitialized);
    CHECK(gate.Supervise(1010U).error == ErrorCode::kNotInitialized);
    CHECK((gate.GetAcceptCount() == 0U) && (gate.GetRejectCount() == 0U));
    CHECK(!gate.IsRestricting());
}

void NothingIsReleasedWithoutAWorkingArbitrator() {
    IpcRingBuffer    ring{};
    IpcBridge        ipc(&ring);
    SafetyArbitrator arbitrator(&ipc); // Init() has not been called
    SotifPlausibilityGate gate(&arbitrator);
    g_handlerCalls = 0U;
    CHECK(gate.Init(SotifPlausibilityConfig{}, &OnAccepted).ok);
    CHECK(gate.Evaluate(Candidate(1U, 1000U), 1010U).error == ErrorCode::kNotInitialized);
    CHECK(gate.Supervise(1010U).error == ErrorCode::kNotInitialized);
    PerceptionCandidateEvent bad = Candidate(2U, 1010U);
    bad.primaryConfidence = 0.1F;
    CHECK(gate.Evaluate(bad, 1015U).error == ErrorCode::kNotInitialized);
    CHECK(gate.GetAcceptCount() == 0U);
    CHECK(g_handlerCalls == 0U);
}

void AdaptorForwardsToTheGate() {
    SetGlobalSotifGate(nullptr);
    SotifGateEventHandler(SoaEvent{}); // No gate, no effect

    static Setup s; // exists as long as it can be registered
    SetGlobalSotifGate(&s.gate);
    SetMonotonicMs((1ULL << 32U) + 1234567U); // The gate works with the lower 32 bits
    SotifGateEventHandler(Encode(Candidate(1U, 1234567U - 41U)));
    CHECK(s.gate.GetLastRejectReason() == SotifRejectReason::kStaleInput);
    SotifGateEventHandler(Encode(Candidate(2U, 1234567U + 1U)));
    CHECK(s.gate.GetLastRejectReason() == SotifRejectReason::kInvalidInput);
    SotifGateEventHandler(Encode(Candidate(3U, 1234567U - 40U)));
    CHECK(s.gate.GetLastRejectReason() == SotifRejectReason::kNone);
    CHECK(g_accepted.sequenceNum == 3U);
    SetGlobalSotifGate(nullptr);
    SotifGateEventHandler(Encode(Candidate(4U, 1234567U)));
    CHECK(s.gate.GetAcceptCount() == 1U);
    CHECK(s.gate.GetRejectCount() == 2U);
    SetMonotonicMs(kStartMs);
}

void WithoutAClockEveryCandidateIsRejected() {
    static Setup s;
    SetGlobalSotifGate(&s.gate);
    FailMonotonicClock();
    std::uint32_t count = 0U;
    for (std::uint32_t const timestampMs : { 0U, 1U, 40U, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFD7U,
                                             0xFFFFFFD8U, 0xFFFFFFFFU }) {
        ++count;
        SotifGateEventHandler(Encode(Candidate(count, timestampMs)));
        CHECK(s.gate.GetReasonCount(SotifRejectReason::kInvalidInput) == count);
    }
    CHECK(s.gate.GetAcceptCount() == 0U);
    CHECK(s.gate.IsRestricting());
    SetMonotonicMs(kStartMs);
    SotifGateEventHandler(Encode(Candidate(1U, static_cast<std::uint32_t>(kStartMs))));
    CHECK(s.gate.GetAcceptCount() == 1U); // The clock works again
    SetGlobalSotifGate(nullptr);
}

void UnknownReasonHasNoCount() {
    Setup s;
    for (std::uint32_t reason = kNumRejectReasons; reason <= 0xFFU; ++reason) {
        CHECK(s.gate.GetReasonCount(static_cast<SotifRejectReason>(reason)) == 0U);
    }
}

} // namespace

int main() {
    int testsPassed = 0;
    RUN(AcceptedCandidateReachesTheHandler);
    RUN(GateWorksWithoutAHandler);
    RUN(EstimatesThatDisagreeAreRejected);
    RUN(OneLowEstimateIsEnoughForARejection);
    RUN(CalibrationDriftIsRejected);
    RUN(EveryFieldIsCheckedForFiniteValues);
    RUN(ValuesOutsideTheirRangeAreRejected);
    RUN(ValuesAtTheirLimitsAreAccepted);
    RUN(AgeLimitIsInclusive);
    RUN(TimestampInTheFutureIsRejected);
    RUN(ReplayAndReorderingAreRejected);
    RUN(LargestStepOfSequenceAndTime);
    RUN(ReplayAfterTheWindowIsStale);
    RUN(RestartedSourceIsAcceptedAgain);
    RUN(WrongSequenceNumberDoesNotBlockTheGate);
    RUN(FirstCandidateHasNoPredecessor);
    RUN(SequenceAndTimeMayWrap);
    RUN(RejectionRestrictsThroughTheArbitrator);
    RUN(RequestIsWithdrawnAfterConsecutiveAccepts);
    RUN(RejectionDoesNotWeakenAMoreSevereState);
    RUN(RequiredStateIsConfigurable);
    RUN(MissingCandidatesRestrict);
    RUN(LongSilenceStaysASilence);
    RUN(EarlierTimeIsNotASilence);
    RUN(EventIsDecodedLittleEndian);
    RUN(PayloadOfWrongLengthCountsAsRejection);
    RUN(InitRefusesInvalidLimits);
    RUN(InitAcceptsTheLimitsOfEveryValue);
    RUN(InitDuringOperationDoesNotLiftARestriction);
    RUN(NothingIsAcceptedBeforeInit);
    RUN(NothingIsReleasedWithoutAWorkingArbitrator);
    RUN(AdaptorForwardsToTheGate);
    RUN(WithoutAClockEveryCandidateIsRejected);
    RUN(UnknownReasonHasNoCount);
    (void)std::printf("%d tests passed\n", testsPassed);
    return 0;
}
