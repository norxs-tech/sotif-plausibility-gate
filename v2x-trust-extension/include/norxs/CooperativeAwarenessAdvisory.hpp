// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        CooperativeAwarenessAdvisory.hpp
 * @brief       Content of one V2X message after its chain, age and value ranges have
 *              been checked.
 *
 *              An advisory is not a SensorFaultEvent and is not passed on to
 *              SafetyArbitrator::IngestFault():
 *
 *                - SensorDomain describes the sensors of the own vehicle. A message of
 *                  another vehicle that fails its check does not reduce the perception
 *                  of the own vehicle.
 *                - The signature shows who has sent the message. It does not show that
 *                  the position, speed and heading in it are true. The consumer treats
 *                  them as an unconfirmed input and compares them with its own sensors
 *                  before it acts on them.
 *
 * @project     sotif-plausibility-gate, v2x-trust-extension
 * @standards   AUTOSAR C++14, SAE J2735, ISO 21448
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_COOPERATIVE_AWARENESS_ADVISORY_HPP
#define NORXS_COOPERATIVE_AWARENESS_ADVISORY_HPP

#include "norxs/V2xCertificate.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace norxs {
namespace v2x {

/// Length of the value that links messages of one pseudonym.
static constexpr std::size_t kPseudonymCorrelationHashLen{8U};

/**
 * @brief Position and motion of the sender. A small part of the SAE J2735 basic safety
 *        message; path history, event flags, brake status and vehicle size are missing.
 */
struct CooperativeAwarenessAdvisory {
    std::int32_t  latitude_1e7;          ///< WGS 84, 1e-7 degrees, -90 to +90 degrees
    std::int32_t  longitude_1e7;         ///< WGS 84, 1e-7 degrees, -180 to +180 degrees
    std::int16_t  speed_cm_s;            ///< 0 and above
    std::int16_t  heading_decidegrees;   ///< 0 to 3599, 0 is north, clockwise
    std::uint32_t msg_timestamp_epoch_s; ///< Unix time of the message

    /**
     * First bytes of SHA-256 of the pseudonym key. It links messages as long as the
     * sender keeps its pseudonym, for example for a track. Pseudonyms change so that a
     * vehicle cannot be followed: do not store this value.
     */
    std::array<std::uint8_t, kPseudonymCorrelationHashLen> pseudonym_correlation_hash;
};

} // namespace v2x
} // namespace norxs

#endif // NORXS_COOPERATIVE_AWARENESS_ADVISORY_HPP
