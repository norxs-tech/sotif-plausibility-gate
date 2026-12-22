// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        V2xNetworkAdapter.cpp
 * @brief       Implementation of the adapter for received V2X messages.
 * @project     sotif-plausibility-gate, v2x-trust-extension
 * @standards   AUTOSAR C++14, IEEE 1609.2, SAE J2735
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "norxs/V2xNetworkAdapter.hpp"
#include "LittleEndian.hpp"

#include <cstring>

namespace norxs {
namespace v2x {

namespace {

constexpr std::int32_t kMaxLatitude1e7{900000000};
constexpr std::int32_t kMaxLongitude1e7{1800000000};
constexpr std::int16_t kMaxHeadingDecidegrees{3599};

void UnpackCertificate(const std::uint8_t* in, V2xCertificate& cert) noexcept {
    std::memcpy(cert.subject_public_key.data(), &in[0], zzta::kEccPublicKeyLen);
    cert.valid_from_epoch_s  = ReadU32Le(&in[zzta::kEccPublicKeyLen]);
    cert.valid_until_epoch_s = ReadU32Le(&in[zzta::kEccPublicKeyLen + 4U]);
    std::memcpy(cert.issuer_signature.data(), &in[zzta::kEccPublicKeyLen + 8U], zzta::kEccSignatureLen);
}

bool ContentInRange(const CooperativeAwarenessAdvisory& a) noexcept {
    return (a.latitude_1e7 >= -kMaxLatitude1e7) && (a.latitude_1e7 <= kMaxLatitude1e7) &&
           (a.longitude_1e7 >= -kMaxLongitude1e7) && (a.longitude_1e7 <= kMaxLongitude1e7) &&
           (a.speed_cm_s >= 0) &&
           (a.heading_decidegrees >= 0) && (a.heading_decidegrees <= kMaxHeadingDecidegrees);
}

void PackAdvisory(const CooperativeAwarenessAdvisory& a, soa::SoaEvent& event) noexcept {
    event.serviceId  = kV2xAdvisoryServiceId;
    event.eventId    = kV2xAdvisoryEventId;
    event.sessionId  = a.msg_timestamp_epoch_s;
    event.payloadLen = static_cast<std::uint8_t>(kAdvisoryPayloadBytes);

    std::uint8_t* const out = event.payload;
    WriteU32Le(static_cast<std::uint32_t>(a.latitude_1e7), &out[0]);
    WriteU32Le(static_cast<std::uint32_t>(a.longitude_1e7), &out[4]);
    WriteU16Le(static_cast<std::uint16_t>(a.speed_cm_s), &out[8]);
    WriteU16Le(static_cast<std::uint16_t>(a.heading_decidegrees), &out[10]);
    WriteU32Le(a.msg_timestamp_epoch_s, &out[12]);
    std::memcpy(&out[kBsmCorePayloadBytes], a.pseudonym_correlation_hash.data(), kPseudonymCorrelationHashLen);
}

} // namespace

V2xNetworkAdapter::V2xNetworkAdapter(zzta::CryptoPlatformInterface& crypto_pal,
                                     const zzta::EccPublicKey&      trusted_root_key,
                                     NowEpochSFn                    now_fn,
                                     V2xFreshnessLimits             limits) noexcept
    : verifier_(crypto_pal, trusted_root_key)
    , crypto_pal_(crypto_pal)
    , now_fn_(now_fn)
    , limits_(limits) {
}

soa::VoidResult V2xNetworkAdapter::Init() noexcept {
    if (now_fn_ == nullptr) {
        return soa::VoidResult::Err(soa::ErrorCode::kNullPointer);
    }
    initialised_ = true;
    return soa::VoidResult::Ok();
}

soa::VoidResult V2xNetworkAdapter::Receive(soa::WireFrame& /*frame*/) noexcept {
    return soa::VoidResult::Err(soa::ErrorCode::kNotInitialized);
}

soa::VoidResult V2xNetworkAdapter::Transmit(soa::WireFrame const& /*frame*/) noexcept {
    return soa::VoidResult::Err(soa::ErrorCode::kNotInitialized);
}

char const* V2xNetworkAdapter::ProtocolName() const noexcept {
    return "V2X-BSM";
}

bool V2xNetworkAdapter::UnpackFrame(soa::WireFrame const& frame, V2xSignedBsm& bsm_out) noexcept {
    if (frame.length != kV2xWireFrameBytes) {
        return false;
    }
    const std::uint8_t* const p = frame.data.data();
    bsm_out.payload_len = ReadU16Le(&p[0]);
    if (bsm_out.payload_len != kBsmCorePayloadBytes) {
        return false;
    }

    std::size_t pos{2U};
    std::memcpy(bsm_out.payload.data(), &p[pos], kMaxBsmPayloadBytes);
    pos += kMaxBsmPayloadBytes;
    UnpackCertificate(&p[pos], bsm_out.pseudonym_cert);
    pos += kCertWireBytes;
    UnpackCertificate(&p[pos], bsm_out.intermediate_cert);
    pos += kCertWireBytes;
    std::memcpy(bsm_out.bsm_signature.data(), &p[pos], zzta::kEccSignatureLen);
    return true;
}

V2xTrustStatus V2xNetworkAdapter::CheckAge(std::uint32_t message_s, std::uint32_t now_s) const noexcept {
    if (message_s > now_s) {
        return ((message_s - now_s) > limits_.max_future_s) ? V2xTrustStatus::kMessageInFuture
                                                            : V2xTrustStatus::kTrusted;
    }
    return ((now_s - message_s) > limits_.max_age_s) ? V2xTrustStatus::kMessageStale
                                                     : V2xTrustStatus::kTrusted;
}

V2xTrustStatus V2xNetworkAdapter::Check(soa::WireFrame const&         frame,
                                        CooperativeAwarenessAdvisory& advisory_out) noexcept {
    V2xSignedBsm bsm{};
    if (!UnpackFrame(frame, bsm)) {
        return V2xTrustStatus::kInvalidInput;
    }

    std::uint32_t const  now_s  = now_fn_();
    V2xTrustStatus const status = verifier_.VerifyChain(bsm, now_s);
    if (status != V2xTrustStatus::kTrusted) {
        return status;
    }

    // The content is authentic from here on.
    const std::uint8_t* const pl = bsm.payload.data();
    advisory_out.latitude_1e7          = static_cast<std::int32_t>(ReadU32Le(&pl[0]));
    advisory_out.longitude_1e7         = static_cast<std::int32_t>(ReadU32Le(&pl[4]));
    advisory_out.speed_cm_s            = static_cast<std::int16_t>(ReadU16Le(&pl[8]));
    advisory_out.heading_decidegrees   = static_cast<std::int16_t>(ReadU16Le(&pl[10]));
    advisory_out.msg_timestamp_epoch_s = ReadU32Le(&pl[12]);

    // A recorded message keeps its valid signature: the age has its own limit.
    V2xTrustStatus const age = CheckAge(advisory_out.msg_timestamp_epoch_s, now_s);
    if (age != V2xTrustStatus::kTrusted) {
        return age;
    }
    if (!ContentInRange(advisory_out)) {
        return V2xTrustStatus::kContentOutOfRange;
    }

    Sha256Digest key_digest{};
    if (crypto_pal_.ComputeSha256(bsm.pseudonym_cert.subject_public_key.data(),
                                  bsm.pseudonym_cert.subject_public_key.size(),
                                  key_digest) != CryptoStatus::kOk) {
        return V2xTrustStatus::kCryptoError;
    }
    std::memcpy(advisory_out.pseudonym_correlation_hash.data(), key_digest.data(), kPseudonymCorrelationHashLen);
    return V2xTrustStatus::kTrusted;
}

soa::VoidResult V2xNetworkAdapter::Deserialise(soa::WireFrame const& frame, soa::SoaEvent& event) noexcept {
    if (!initialised_) {
        return soa::VoidResult::Err(soa::ErrorCode::kNotInitialized);
    }

    CooperativeAwarenessAdvisory advisory{};
    last_trust_status_ = Check(frame, advisory);
    switch (last_trust_status_) {
        case V2xTrustStatus::kTrusted:
            PackAdvisory(advisory, event);
            return soa::VoidResult::Ok();
        case V2xTrustStatus::kInvalidInput:
        case V2xTrustStatus::kContentOutOfRange:
            return soa::VoidResult::Err(soa::ErrorCode::kInvalidArgument);
        case V2xTrustStatus::kCryptoError:
            return soa::VoidResult::Err(soa::ErrorCode::kUnknown);
        case V2xTrustStatus::kRootSignatureInvalid:
        case V2xTrustStatus::kIntermediateExpired:
        case V2xTrustStatus::kLeafSignatureInvalid:
        case V2xTrustStatus::kLeafExpired:
        case V2xTrustStatus::kBsmSignatureInvalid:
        case V2xTrustStatus::kMessageStale:
        case V2xTrustStatus::kMessageInFuture:
        default:
            return soa::VoidResult::Err(soa::ErrorCode::kUnauthorized);
    }
}

soa::VoidResult V2xNetworkAdapter::Serialise(soa::SoaEvent const& event, soa::WireFrame& frame) noexcept {
    if (!initialised_) {
        return soa::VoidResult::Err(soa::ErrorCode::kNotInitialized);
    }
    if ((event.serviceId != kV2xAdvisoryServiceId) || (event.eventId != kV2xAdvisoryEventId) ||
        (event.payloadLen != kAdvisoryPayloadBytes)) {
        return soa::VoidResult::Err(soa::ErrorCode::kInvalidArgument);
    }
    std::memcpy(frame.data.data(), event.payload, kAdvisoryPayloadBytes);
    frame.length = static_cast<std::uint16_t>(kAdvisoryPayloadBytes);
    return soa::VoidResult::Ok();
}

} // namespace v2x
} // namespace norxs
