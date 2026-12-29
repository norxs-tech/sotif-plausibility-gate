// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        SotifPlausibilityGate.cpp
 * @brief       Implementation of the plausibility gate.
 * @project     sotif-plausibility-gate
 * @standards   AUTOSAR C++14, ISO 21448 (SOTIF), POSIX
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "norxs/SotifPlausibilityGate.hpp"

#include <cmath>
#include <cstring>
#include <limits>
#include <time.h>

namespace norxs {
namespace sotif {

namespace {

SotifPlausibilityGate* g_globalGate{ nullptr };

/// Half of the 32 bit range: a larger difference means "in the future".
constexpr std::uint32_t kHalfRange = 0x7FFFFFFFU;

static_assert((sizeof(float) == 4U) && std::numeric_limits<float>::is_iec559,
              "The payload carries IEEE 754 binary32 values");

bool IsFinite(float v) noexcept {
    return std::isfinite(v);
}

/// Range check that is false for NaN.
bool IsWithin(float v, float low, float high) noexcept {
    return (v >= low) && (v <= high);
}

/// CLOCK_MONOTONIC in ms, lower 32 bits. Returns false if the clock fails.
bool ReadMonotonicMs(std::uint32_t& ms_out) noexcept {
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return false;
    }
    std::uint64_t const ms = (static_cast<std::uint64_t>(ts.tv_sec) * 1000ULL) +
                             (static_cast<std::uint64_t>(ts.tv_nsec) / 1000000ULL);
    ms_out = static_cast<std::uint32_t>(ms & 0xFFFFFFFFULL);
    return true;
}

std::uint32_t ReadU32Le(std::uint8_t const* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8U) |
           (static_cast<std::uint32_t>(p[2]) << 16U) |
           (static_cast<std::uint32_t>(p[3]) << 24U);
}

float ReadF32Le(std::uint8_t const* p) noexcept {
    std::uint32_t const bits = ReadU32Le(p);
    float               value = 0.0F;
    std::memcpy(&value, &bits, sizeof(value));
    return value;
}

} // namespace

SotifPlausibilityGate::SotifPlausibilityGate(SafetyArbitrator* arbitrator) noexcept
    : arbitrator_(arbitrator) {
}

VoidResult SotifPlausibilityGate::Init(SotifPlausibilityConfig const& config,
                                       AcceptedHandler                handler) noexcept {
    if (arbitrator_ == nullptr) {
        return VoidResult::Err(ErrorCode::kNullPointer);
    }

    bool const limitsValid =
        IsWithin(config.maxConfidenceDisagreement, 0.0F, 1.0F) &&
        IsWithin(config.minConfidence, 0.0F, 1.0F) &&
        IsFinite(config.maxCalibrationDrift) && (config.maxCalibrationDrift >= 0.0F);
    bool const timesValid = (config.maxInputAgeMs <= kHalfRange) &&
                            (config.maxCandidateGapMs <= kHalfRange) &&
                            (config.recoveryAcceptCount != 0U);
    bool const stateValid = (config.requiredState > SafeState::kFullOperation) &&
                            (config.requiredState <= SafeState::kMinimalRiskCondition);
    if ((!limitsValid) || (!timesValid) || (!stateValid)) {
        return VoidResult::Err(ErrorCode::kInvalidArgument);
    }

    config_             = config;
    acceptedHandler_    = handler;
    hasAccepted_        = false;
    gapRunning_         = false; // RestartGap() follows with the next candidate or cycle
    consecutiveAccepts_ = 0U;    // A restriction stays in force until the count is complete
    initialised_        = true;
    return VoidResult::Ok();
}

// ----------------------------------------------------------------------------
// Checks. Each returns kNone if the candidate passes.
// ----------------------------------------------------------------------------

SotifRejectReason SotifPlausibilityGate::CheckValues(PerceptionCandidateEvent const& c) noexcept {
    bool const valid = IsFinite(c.lateralAccelMps2) &&
                       IsFinite(c.longitudinalDecelMps2) &&
                       IsFinite(c.steeringAngleDeg) &&
                       IsWithin(c.primaryConfidence, 0.0F, 1.0F) &&
                       IsWithin(c.secondaryConfidence, 0.0F, 1.0F) &&
                       IsFinite(c.calibrationDriftMetric) && (c.calibrationDriftMetric >= 0.0F);
    return valid ? SotifRejectReason::kNone : SotifRejectReason::kInvalidInput;
}

SotifRejectReason SotifPlausibilityGate::CheckTime(PerceptionCandidateEvent const& c,
                                                   std::uint32_t                   nowMs) const noexcept {
    // Unsigned differences stay correct when the 32 bit counters wrap.
    std::uint32_t const ageMs = nowMs - c.timestampMs;
    if (ageMs > kHalfRange) {
        return SotifRejectReason::kInvalidInput; // Timestamp in the future
    }
    if (ageMs > config_.maxInputAgeMs) {
        return SotifRejectReason::kStaleInput;
    }

    // Replay guard. A copy of the last accepted candidate, or of an older one, is
    // stale as soon as the last accepted one is stale. From then on any sequence
    // number is accepted, so that a source that has been restarted, or one frame
    // with a wrong number, cannot block the gate for good.
    if (hasAccepted_ && ((nowMs - acceptedTimestampMs_) <= config_.maxInputAgeMs)) {
        std::uint32_t const advance = c.sequenceNum - acceptedSequence_;
        std::uint32_t const elapsed = c.timestampMs - acceptedTimestampMs_;
        if ((advance == 0U) || (advance > kHalfRange) || (elapsed > kHalfRange)) {
            return SotifRejectReason::kSequenceAnomaly;
        }
    }
    return SotifRejectReason::kNone;
}

SotifRejectReason SotifPlausibilityGate::CheckPlausibility(PerceptionCandidateEvent const& c) const noexcept {
    if ((c.primaryConfidence < config_.minConfidence) ||
        (c.secondaryConfidence < config_.minConfidence)) {
        return SotifRejectReason::kLowConfidence;
    }
    if (std::fabs(c.primaryConfidence - c.secondaryConfidence) > config_.maxConfidenceDisagreement) {
        return SotifRejectReason::kCrossEstimateDisagreement;
    }
    if (c.calibrationDriftMetric > config_.maxCalibrationDrift) {
        return SotifRejectReason::kCalibrationDrift;
    }
    return SotifRejectReason::kNone;
}

// ----------------------------------------------------------------------------
// Decision
// ----------------------------------------------------------------------------

VoidResult SotifPlausibilityGate::UpdateRequest() noexcept {
    SafeState const state = restricting_.load(std::memory_order_relaxed)
        ? config_.requiredState
        : SafeState::kFullOperation;
    return arbitrator_->RequestMinimumState(state);
}

void SotifPlausibilityGate::RestartGap(std::uint32_t nowMs) noexcept {
    gapRunning_ = true;
    gapStartMs_ = nowMs;
    silent_     = false;
}

void SotifPlausibilityGate::Restrict(SotifRejectReason reason) noexcept {
    consecutiveAccepts_ = 0U;
    restricting_.store(true, std::memory_order_relaxed);
    lastReason_.store(static_cast<std::uint8_t>(reason), std::memory_order_relaxed);
    reasonCount_[static_cast<std::size_t>(reason)].fetch_add(1U, std::memory_order_relaxed);
}

VoidResult SotifPlausibilityGate::Reject(SotifRejectReason reason) noexcept {
    Restrict(reason);
    rejectCount_.fetch_add(1U, std::memory_order_relaxed);
    VoidResult const request = UpdateRequest();
    return request.ok ? VoidResult::Err(ErrorCode::kInvalidArgument) : request;
}

VoidResult SotifPlausibilityGate::Evaluate(PerceptionCandidateEvent const& candidate,
                                           std::uint32_t                   nowMs) noexcept {
    if (!initialised_) {
        return VoidResult::Err(ErrorCode::kNotInitialized);
    }
    RestartGap(nowMs);

    SotifRejectReason reason = CheckValues(candidate);
    if (reason == SotifRejectReason::kNone) {
        reason = CheckTime(candidate, nowMs);
    }
    if (reason == SotifRejectReason::kNone) {
        reason = CheckPlausibility(candidate);
    }
    if (reason != SotifRejectReason::kNone) {
        return Reject(reason);
    }

    hasAccepted_         = true;
    acceptedSequence_    = candidate.sequenceNum;
    acceptedTimestampMs_ = candidate.timestampMs;

    if (consecutiveAccepts_ < config_.recoveryAcceptCount) {
        ++consecutiveAccepts_;
    }
    if (consecutiveAccepts_ >= config_.recoveryAcceptCount) {
        restricting_.store(false, std::memory_order_relaxed);
    }
    VoidResult const request = UpdateRequest();
    if (!request.ok) {
        return request; // The arbitrator does not work: nothing is released
    }

    lastReason_.store(static_cast<std::uint8_t>(SotifRejectReason::kNone), std::memory_order_relaxed);
    acceptCount_.fetch_add(1U, std::memory_order_relaxed);
    reasonCount_[0U].fetch_add(1U, std::memory_order_relaxed);
    if (acceptedHandler_ != nullptr) {
        acceptedHandler_(candidate);
    }
    return VoidResult::Ok();
}

VoidResult SotifPlausibilityGate::IngestSoaEvent(SoaEvent const& event, std::uint32_t nowMs) noexcept {
    if (!initialised_) {
        return VoidResult::Err(ErrorCode::kNotInitialized);
    }
    if (event.payloadLen != kCandidatePayloadBytes) {
        RestartGap(nowMs);
        return Reject(SotifRejectReason::kInvalidInput);
    }

    std::uint8_t const* const p = event.payload;
    PerceptionCandidateEvent candidate{};
    candidate.lateralAccelMps2       = ReadF32Le(&p[0U]);
    candidate.longitudinalDecelMps2  = ReadF32Le(&p[4U]);
    candidate.steeringAngleDeg       = ReadF32Le(&p[8U]);
    candidate.primaryConfidence      = ReadF32Le(&p[12U]);
    candidate.secondaryConfidence    = ReadF32Le(&p[16U]);
    candidate.calibrationDriftMetric = ReadF32Le(&p[20U]);
    candidate.timestampMs            = ReadU32Le(&p[24U]);
    candidate.sequenceNum            = ReadU32Le(&p[28U]);
    return Evaluate(candidate, nowMs);
}

VoidResult SotifPlausibilityGate::Supervise(std::uint32_t nowMs) noexcept {
    if (!initialised_) {
        return VoidResult::Err(ErrorCode::kNotInitialized);
    }
    if (!gapRunning_) {
        RestartGap(nowMs);
    }
    // silent_ is left by the next candidate only, so that a gap longer than the
    // range of the time does not look short again.
    std::uint32_t const gapMs = nowMs - gapStartMs_;
    if ((!silent_) && (gapMs > config_.maxCandidateGapMs) && (gapMs <= kHalfRange)) {
        silent_ = true;
        Restrict(SotifRejectReason::kNoInput);
    }

    VoidResult const request = UpdateRequest();
    if (!request.ok) {
        return request;
    }
    return silent_ ? VoidResult::Err(ErrorCode::kTimeout) : VoidResult::Ok();
}

// ----------------------------------------------------------------------------
// Observation
// ----------------------------------------------------------------------------

SotifRejectReason SotifPlausibilityGate::GetLastRejectReason() const noexcept {
    return static_cast<SotifRejectReason>(lastReason_.load(std::memory_order_relaxed));
}

bool SotifPlausibilityGate::IsRestricting() const noexcept {
    return restricting_.load(std::memory_order_relaxed);
}

std::uint32_t SotifPlausibilityGate::GetAcceptCount() const noexcept {
    return acceptCount_.load(std::memory_order_relaxed);
}

std::uint32_t SotifPlausibilityGate::GetRejectCount() const noexcept {
    return rejectCount_.load(std::memory_order_relaxed);
}

std::uint32_t SotifPlausibilityGate::GetReasonCount(SotifRejectReason reason) const noexcept {
    std::size_t const index = static_cast<std::size_t>(reason);
    return (index < kNumRejectReasons) ? reasonCount_[index].load(std::memory_order_relaxed) : 0U;
}

// ----------------------------------------------------------------------------
// Adaptor
// ----------------------------------------------------------------------------

void SetGlobalSotifGate(SotifPlausibilityGate* gate) noexcept {
    g_globalGate = gate;
}

void SotifGateEventHandler(SoaEvent const& event) noexcept {
    if (g_globalGate == nullptr) {
        return;
    }
    std::uint32_t nowMs = 0U;
    if (ReadMonotonicMs(nowMs)) {
        (void)g_globalGate->IngestSoaEvent(event, nowMs);
    } else {
        // Without a time the age of the candidate is unknown. The gate rejects an event
        // without a payload, whatever the time is.
        (void)g_globalGate->IngestSoaEvent(SoaEvent{}, nowMs);
    }
}

} // namespace sotif
} // namespace norxs
