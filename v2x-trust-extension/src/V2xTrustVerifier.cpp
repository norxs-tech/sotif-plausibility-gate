// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        V2xTrustVerifier.cpp
 * @brief       Implementation of the chain check.
 * @project     sotif-plausibility-gate, v2x-trust-extension
 * @standards   AUTOSAR C++14, IEEE 1609.2, ISO/SAE 21434
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "norxs/V2xTrustVerifier.hpp"
#include "LittleEndian.hpp"

#include <cstring>

namespace norxs {
namespace v2x {

namespace {
constexpr std::size_t kCertSignedBytes{zzta::kEccPublicKeyLen + 4U + 4U};
} // namespace

V2xTrustVerifier::V2xTrustVerifier(CryptoPlatformInterface& crypto_pal,
                                   const EccPublicKey&      trusted_root_key) noexcept
    : crypto_pal_(crypto_pal)
    , trusted_root_key_(trusted_root_key) {
}

V2xTrustStatus V2xTrustVerifier::VerifySignature(const std::uint8_t*    data,
                                                 std::size_t            len,
                                                 const CryptoSignature& signature,
                                                 const EccPublicKey&    public_key,
                                                 V2xTrustStatus         if_invalid) noexcept {
    Sha256Digest digest{};
    if (crypto_pal_.ComputeSha256(data, len, digest) != CryptoStatus::kOk) {
        return V2xTrustStatus::kCryptoError;
    }
    switch (crypto_pal_.VerifyEccSignature(digest, signature, public_key)) {
        case CryptoStatus::kOk:
            return V2xTrustStatus::kTrusted;
        case CryptoStatus::kVerifyFailed:
        case CryptoStatus::kInvalidParam: // For example a key that is not on the curve
            return if_invalid;
        case CryptoStatus::kHwFault:
        case CryptoStatus::kNotSupported:
        case CryptoStatus::kInternalError:
        default:
            return V2xTrustStatus::kCryptoError;
    }
}

V2xTrustStatus V2xTrustVerifier::VerifyCertificate(const V2xCertificate& cert,
                                                   const EccPublicKey&   issuer_key,
                                                   std::uint32_t         now_epoch_s,
                                                   V2xTrustStatus        if_invalid,
                                                   V2xTrustStatus        if_expired) noexcept {
    std::array<std::uint8_t, kCertSignedBytes> data{};
    std::memcpy(&data[0], cert.subject_public_key.data(), zzta::kEccPublicKeyLen);
    WriteU32Le(cert.valid_from_epoch_s, &data[zzta::kEccPublicKeyLen]);
    WriteU32Le(cert.valid_until_epoch_s, &data[zzta::kEccPublicKeyLen + 4U]);

    V2xTrustStatus const status = VerifySignature(data.data(), data.size(),
                                                  cert.issuer_signature, issuer_key, if_invalid);
    if (status != V2xTrustStatus::kTrusted) {
        return status;
    }
    bool const valid = (now_epoch_s != 0U) && // 0: the receiver has no valid time
                       (now_epoch_s >= cert.valid_from_epoch_s) &&
                       (now_epoch_s < cert.valid_until_epoch_s);
    return valid ? V2xTrustStatus::kTrusted : if_expired;
}

V2xTrustStatus V2xTrustVerifier::VerifyChain(const V2xSignedBsm& bsm,
                                             std::uint32_t       now_epoch_s) noexcept {
    if ((bsm.payload_len == 0U) || (bsm.payload_len > kMaxBsmPayloadBytes)) {
        return V2xTrustStatus::kInvalidInput;
    }

    V2xTrustStatus status = VerifyCertificate(bsm.intermediate_cert, trusted_root_key_, now_epoch_s,
                                              V2xTrustStatus::kRootSignatureInvalid,
                                              V2xTrustStatus::kIntermediateExpired);
    if (status == V2xTrustStatus::kTrusted) {
        status = VerifyCertificate(bsm.pseudonym_cert, bsm.intermediate_cert.subject_public_key,
                                   now_epoch_s, V2xTrustStatus::kLeafSignatureInvalid,
                                   V2xTrustStatus::kLeafExpired);
    }
    if (status == V2xTrustStatus::kTrusted) {
        status = VerifySignature(bsm.payload.data(), bsm.payload_len, bsm.bsm_signature,
                                 bsm.pseudonym_cert.subject_public_key,
                                 V2xTrustStatus::kBsmSignatureInvalid);
    }
    return status;
}

} // namespace v2x
} // namespace norxs
