// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        SotifPlausibilityGate.hpp
 * @brief       Plausibility gate for driving-command candidates of a perception
 *              function, placed in front of the SafetyArbitrator of the SOA gateway.
 *
 *              The SafetyArbitrator reacts to failed sensor domains and checks
 *              commands against fixed physical limits. ISO 21448 (SOTIF) is about a
 *              different case: every sensor domain is healthy, every value is within
 *              its limits, and the output is wrong because of an insufficiency of the
 *              function. This gate checks three properties of a candidate that can be
 *              decided without a learned component:
 *
 *                - two independent confidence estimates are high enough and agree,
 *                - the calibration drift is below its limit,
 *                - the candidate is fresh, not a replay, and candidates keep coming.
 *
 *              Position in the pipeline:
 *
 *              [Perception domain]
 *                    │  SOME/IP event with a PerceptionCandidateEvent
 *                    ▼
 *              [SoaServiceManager::ProcessEvents()]
 *                    ▼
 *              ╔══════════════════════════════╗
 *              ║   SotifPlausibilityGate      ║  ← THIS MODULE
 *              ╚══════════════╤═══════════════╝
 *                  accepted   │   rejected or no candidate
 *                    ┌────────┴────────┐
 *                    ▼                 ▼
 *              [AcceptedHandler,   [SafetyArbitrator::RequestMinimumState()]
 *               Validate*()]           │  max(request, sensor state)
 *                                      ▼
 *                                  [IpcBridge → Cortex-M7 safety supervisor]
 *
 *              The gate never sends a command itself. It requires a minimum state
 *              from the arbitrator, which combines it with the state of the sensor
 *              domains by maximum. A rejection can therefore restrict the vehicle and
 *              cannot weaken a minimal risk condition or an emergency stop.
 *
 * @project     sotif-plausibility-gate
 * @standards   AUTOSAR C++14, ISO 21448 (SOTIF), POSIX
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_SOTIF_SOTIFPLAUSIBILITYGATE_HPP
#define NORXS_SOTIF_SOTIFPLAUSIBILITYGATE_HPP

#include "SafetyArbitrator.hpp"
#include "SoaServiceManager.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

namespace norxs {
namespace sotif {

using norxs::soa::ErrorCode;
using norxs::soa::SafeState;
using norxs::soa::SafetyArbitrator;
using norxs::soa::SoaEvent;
using norxs::soa::VoidResult;

// ============================================================================
// Perception candidate
// ============================================================================

/**
 * @brief Driving-command candidate of the perception function.
 *
 * Payload of the SoaEvent, 32 bytes, little endian, in the order of the fields.
 * Floating point values are IEEE 754 binary32.
 */
struct PerceptionCandidateEvent {
    float         lateralAccelMps2       { 0.0F };
    float         longitudinalDecelMps2  { 0.0F };
    float         steeringAngleDeg       { 0.0F };
    float         primaryConfidence      { 0.0F }; ///< [0, 1], estimate of the function itself
    float         secondaryConfidence    { 0.0F }; ///< [0, 1], independent second estimate
    float         calibrationDriftMetric { 0.0F }; ///< >= 0, from the calibration check
    std::uint32_t timestampMs            { 0U };   ///< Monotonic, clock domain of nowMs
    std::uint32_t sequenceNum            { 0U };   ///< Increases with every candidate, wraps
};

static constexpr std::uint8_t kCandidatePayloadBytes = 32U;

// ============================================================================
// Reason of the last decision
// ============================================================================

enum class SotifRejectReason : std::uint8_t {
    kNone                      = 0U, ///< Accepted
    kInvalidInput              = 1U, ///< Wrong length, value not finite or outside its range,
                                     ///  or timestamp in the future
    kStaleInput                = 2U, ///< Older than maxInputAgeMs
    kSequenceAnomaly           = 3U, ///< Repeated or older sequence number or timestamp
    kCrossEstimateDisagreement = 4U, ///< Difference of the estimates above its limit
    kLowConfidence             = 5U, ///< One estimate below minConfidence
    kCalibrationDrift          = 6U, ///< Drift above its limit
    kNoInput                   = 7U  ///< No candidate for maxCandidateGapMs
};

static constexpr std::size_t kNumRejectReasons = 8U;

// ============================================================================
// Configuration
//
// The three limits of the plausibility checks and the age are examples. They have
// to be derived for the function and the vehicle, see README.md.
// ============================================================================

struct SotifPlausibilityConfig {
    float         maxConfidenceDisagreement { 0.25F };
    float         minConfidence             { 0.60F };
    float         maxCalibrationDrift       { 0.15F };
    std::uint32_t maxInputAgeMs             { 40U };
    std::uint32_t maxCandidateGapMs         { norxs::soa::kSensorTimeoutMs };
    std::uint32_t recoveryAcceptCount       { norxs::soa::kFaultThreshold }; ///< Consecutive
    SafeState     requiredState             { SafeState::kReducedDynamics }; ///< While rejecting
};

/// Called with every accepted candidate, in the context of Evaluate().
using AcceptedHandler = void (*)(PerceptionCandidateEvent const&);

// ============================================================================
// SotifPlausibilityGate
// ============================================================================

/**
 * @brief Init() is called before the threads start. Evaluate(), IngestSoaEvent() and
 *        Supervise() are called from one thread, the one that also runs
 *        SafetyArbitrator::Arbitrate(). The counters, the reason and IsRestricting()
 *        can be read from any thread.
 */
class SotifPlausibilityGate final {
public:
    /**
     * @param arbitrator  Non-owning, must outlive this object. The gate is its only
     *                    external monitor, see SafetyArbitrator::RequestMinimumState().
     */
    explicit SotifPlausibilityGate(SafetyArbitrator* arbitrator) noexcept;
    ~SotifPlausibilityGate() noexcept = default;

    SotifPlausibilityGate(SotifPlausibilityGate const&)            = delete;
    SotifPlausibilityGate& operator=(SotifPlausibilityGate const&) = delete;
    SotifPlausibilityGate(SotifPlausibilityGate&&)                 = delete;
    SotifPlausibilityGate& operator=(SotifPlausibilityGate&&)      = delete;

    /**
     * @param config   Limits. Values that are not finite or outside their range, a
     *                 count of 0 and a requiredState of kFullOperation or
     *                 kEmergencyStop are refused.
     * @param handler  Receives the accepted candidates, may be nullptr if the caller
     *                 uses the result of Evaluate().
     *
     * A further call starts the replay guard and the supervision again. It does not lift
     * a restriction: config.recoveryAcceptCount accepted candidates have to follow.
     *
     * @return Err(kNullPointer), Err(kInvalidArgument), or Ok().
     */
    VoidResult Init(SotifPlausibilityConfig const& config,
                    AcceptedHandler                handler = nullptr) noexcept;

    /**
     * @brief  Check one candidate. Only a candidate that passes every check is
     *         accepted and handed to the AcceptedHandler.
     *
     *         The first rejection requires config.requiredState from the arbitrator.
     *         The request is withdrawn after config.recoveryAcceptCount accepted
     *         candidates in a row.
     *
     * @param  nowMs  Monotonic time in ms, may wrap.
     * @return Ok() if the candidate is accepted; Err(kInvalidArgument) if it is
     *         rejected, see GetLastRejectReason(); Err(kNotInitialized) if the gate
     *         or the arbitrator is not initialized.
     */
    VoidResult Evaluate(PerceptionCandidateEvent const& candidate,
                        std::uint32_t                   nowMs) noexcept;

    /**
     * @brief  Decode the payload of an event and check it with Evaluate(). A payload
     *         of another length counts as a rejected candidate.
     */
    VoidResult IngestSoaEvent(SoaEvent const& event, std::uint32_t nowMs) noexcept;

    /**
     * @brief  Detect that candidates have stopped. Call it in every arbitration
     *         cycle, before SafetyArbitrator::Arbitrate(). The time runs from the
     *         first call, then from the last candidate, accepted or not.
     * @return Ok(), or Err(kTimeout) while no candidate has arrived for longer than
     *         config.maxCandidateGapMs.
     */
    VoidResult Supervise(std::uint32_t nowMs) noexcept;

    SotifRejectReason GetLastRejectReason() const noexcept;
    bool              IsRestricting() const noexcept; ///< The request is in force
    std::uint32_t     GetAcceptCount() const noexcept;
    std::uint32_t     GetRejectCount() const noexcept;
    std::uint32_t     GetReasonCount(SotifRejectReason reason) const noexcept;

private:
    static SotifRejectReason CheckValues(PerceptionCandidateEvent const& c) noexcept;
    SotifRejectReason CheckTime(PerceptionCandidateEvent const& c,
                                std::uint32_t                   nowMs) const noexcept;
    SotifRejectReason CheckPlausibility(PerceptionCandidateEvent const& c) const noexcept;

    void       RestartGap(std::uint32_t nowMs) noexcept;
    void       Restrict(SotifRejectReason reason) noexcept;
    VoidResult Reject(SotifRejectReason reason) noexcept;
    VoidResult UpdateRequest() noexcept;

    SafetyArbitrator*       arbitrator_;
    AcceptedHandler         acceptedHandler_{ nullptr };
    SotifPlausibilityConfig config_{};

    // Replay guard, moved by accepted candidates only
    bool          hasAccepted_        { false };
    std::uint32_t acceptedSequence_   { 0U };
    std::uint32_t acceptedTimestampMs_{ 0U };

    // Supervision of the candidate stream
    bool          gapRunning_         { false };
    bool          silent_             { false };
    std::uint32_t gapStartMs_         { 0U };
    std::uint32_t consecutiveAccepts_ { 0U };

    std::atomic<bool>          restricting_    { false };
    std::atomic<std::uint8_t>  lastReason_     { 0U };
    std::atomic<std::uint32_t> acceptCount_    { 0U };
    std::atomic<std::uint32_t> rejectCount_    { 0U };
    std::array<std::atomic<std::uint32_t>, kNumRejectReasons> reasonCount_{};

    bool initialised_{ false };
};

// ============================================================================
// Adaptor for SoaServiceManager::Subscribe()
// ============================================================================

/// Instance used by SotifGateEventHandler(). Set before ProcessEvents(). Non-owning: the gate must
/// exist until another one or a null pointer is set.
void SetGlobalSotifGate(SotifPlausibilityGate* gate) noexcept;

/// EventHandler of the perception service. Reads CLOCK_MONOTONIC. If the clock fails, the event
/// counts as a rejected candidate.
void SotifGateEventHandler(SoaEvent const& event) noexcept;

} // namespace sotif
} // namespace norxs

#endif // NORXS_SOTIF_SOTIFPLAUSIBILITYGATE_HPP
