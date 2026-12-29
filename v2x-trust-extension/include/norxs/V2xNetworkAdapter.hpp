// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        V2xNetworkAdapter.hpp
 * @brief       NetworkAdapter of the SOA gateway for received V2X messages.
 *
 *              Deserialise() takes a frame, checks the certificate chain, the age of the
 *              message and the ranges of its values, and creates an event with a
 *              CooperativeAwarenessAdvisory. The event is written only if every check
 *              has passed.
 *
 *              Receive() and Transmit() belong to the radio of the integration (DSRC or
 *              C-V2X) and return Err(kNotInitialized). Serialise() packs an advisory for
 *              the distribution inside the vehicle.
 *
 * @project     sotif-plausibility-gate, v2x-trust-extension
 * @standards   AUTOSAR C++14, IEEE 1609.2, SAE J2735
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_V2X_NETWORK_ADAPTER_HPP
#define NORXS_V2X_NETWORK_ADAPTER_HPP

#include "NetworkAdapter.hpp"
#include "norxs/CooperativeAwarenessAdvisory.hpp"
#include "norxs/V2xTrustVerifier.hpp"

namespace norxs {
namespace v2x {

/// Key, validity from, validity until, signature.
static constexpr std::size_t kCertWireBytes{zzta::kEccPublicKeyLen + 4U + 4U + zzta::kEccSignatureLen};

/// Payload length (2), payload field, pseudonym certificate, intermediate certificate, signature.
static constexpr std::size_t kV2xWireFrameBytes{
    2U + kMaxBsmPayloadBytes + (2U * kCertWireBytes) + zzta::kEccSignatureLen};
static_assert(kV2xWireFrameBytes == 468U, "Frame layout has changed");

/// Latitude (4), longitude (4), speed (2), heading (2), time (4), little endian.
static constexpr std::size_t kBsmCorePayloadBytes{16U};

/// The payload of a frame followed by the pseudonym hash.
static constexpr std::size_t kAdvisoryPayloadBytes{kBsmCorePayloadBytes + kPseudonymCorrelationHashLen};

/// Service of the advisory. Example values, to be assigned by the integration.
static constexpr std::uint16_t kV2xAdvisoryServiceId{0x1900U};
static constexpr std::uint16_t kV2xAdvisoryEventId{0x1901U};

/// Clock of the integration, Unix time in seconds, 0 without a valid time.
using NowEpochSFn = std::uint32_t (*)();

/// Accepted age of a message. The time of a message has a resolution of one second.
struct V2xFreshnessLimits {
    std::uint32_t max_age_s;    ///< Oldest message that is accepted
    std::uint32_t max_future_s; ///< Allowance for the difference of the two clocks
};

class V2xNetworkAdapter final : public soa::NetworkAdapter {
public:
    /**
     * @param crypto_pal        Crypto provider, must outlive this object.
     * @param trusted_root_key  Public key of the root.
     * @param now_fn            Clock. Init() refuses nullptr.
     * @param limits            Accepted age.
     */
    V2xNetworkAdapter(zzta::CryptoPlatformInterface& crypto_pal,
                      const zzta::EccPublicKey&      trusted_root_key,
                      NowEpochSFn                    now_fn,
                      V2xFreshnessLimits             limits) noexcept;

    ~V2xNetworkAdapter() noexcept override = default;

    V2xNetworkAdapter(const V2xNetworkAdapter&)            = delete;
    V2xNetworkAdapter& operator=(const V2xNetworkAdapter&) = delete;
    V2xNetworkAdapter(V2xNetworkAdapter&&)                 = delete;
    V2xNetworkAdapter& operator=(V2xNetworkAdapter&&)      = delete;

    /// @return Err(kNullPointer) without a clock.
    soa::VoidResult Init() noexcept override;

    /// Belongs to the radio of the integration, returns Err(kNotInitialized).
    soa::VoidResult Receive(soa::WireFrame& frame) noexcept override;

    /**
     * @return Ok() with a complete event;
     *         Err(kInvalidArgument) for a frame of another length or values outside
     *         their range; Err(kUnauthorized) if the chain or the age is not in order;
     *         Err(kUnknown) if the crypto provider reports a fault.
     *         GetLastTrustStatus() gives the reason. event is not changed on an error.
     */
    soa::VoidResult Deserialise(soa::WireFrame const& frame, soa::SoaEvent& event) noexcept override;

    /// Pack an advisory event into a frame, without a signature.
    soa::VoidResult Serialise(soa::SoaEvent const& event, soa::WireFrame& frame) noexcept override;

    /// Belongs to the radio of the integration, returns Err(kNotInitialized).
    soa::VoidResult Transmit(soa::WireFrame const& frame) noexcept override;

    char const* ProtocolName() const noexcept override;

    /// Result of the last Deserialise().
    [[gnu::warn_unused_result]] V2xTrustStatus GetLastTrustStatus() const noexcept { return last_trust_status_; }

private:
    [[gnu::warn_unused_result]] static bool UnpackFrame(soa::WireFrame const& frame, V2xSignedBsm& bsm_out) noexcept;
    [[gnu::warn_unused_result]] V2xTrustStatus Check(soa::WireFrame const&         frame,
                                                     CooperativeAwarenessAdvisory& advisory_out) noexcept;
    [[gnu::warn_unused_result]] V2xTrustStatus CheckAge(std::uint32_t message_s, std::uint32_t now_s) const noexcept;

    V2xTrustVerifier               verifier_;
    zzta::CryptoPlatformInterface& crypto_pal_;
    NowEpochSFn                    now_fn_;
    V2xFreshnessLimits             limits_;
    V2xTrustStatus                 last_trust_status_{V2xTrustStatus::kInvalidInput};
    bool                           initialised_{false};
};

} // namespace v2x
} // namespace norxs

#endif // NORXS_V2X_NETWORK_ADAPTER_HPP
