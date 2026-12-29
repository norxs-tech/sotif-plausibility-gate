// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        V2xCertificate.hpp
 * @brief       Certificate chain and signed message for vehicle-to-everything (V2X)
 *              communication, reduced to the fields that the chain check needs.
 *
 *              zonal-zero-trust-auth pins the public keys of the nodes of one vehicle.
 *              A V2X receiver meets senders it has never seen. IEEE 1609.2 solves this
 *              with certificates: a short-lived pseudonym certificate signs the message,
 *              an intermediate authority signs the pseudonym certificate, and a root
 *              that the receiver trusts signs the intermediate one.
 *
 *              The structures follow this order of trust. The encoding is the one of
 *              this repository and differs from IEEE 1609.2. Revocation, permissions
 *              (PSID/SSP), geographic regions and the provisioning of pseudonyms belong to
 *              the V2X stack of the vehicle, see README.md.
 *
 * @project     sotif-plausibility-gate, v2x-trust-extension
 * @standards   AUTOSAR C++14, IEEE 1609.2, SAE J2735, ISO/SAE 21434
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_V2X_CERTIFICATE_HPP
#define NORXS_V2X_CERTIFICATE_HPP

#include "zzta/CryptoPlatformInterface.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace norxs {
namespace v2x {

using zzta::CryptoPlatformInterface;
using zzta::CryptoSignature;
using zzta::CryptoStatus;
using zzta::EccPublicKey;
using zzta::Sha256Digest;

/// Longest message payload of a frame.
static constexpr std::size_t kMaxBsmPayloadBytes{192U};

/**
 * @brief Public key with a validity period, signed by its issuer. Used for the
 *        intermediate certificate and for the pseudonym certificate.
 */
struct V2xCertificate {
    EccPublicKey    subject_public_key;
    std::uint32_t   valid_from_epoch_s;  ///< First valid second, Unix time
    std::uint32_t   valid_until_epoch_s; ///< First second that is not valid any more
    CryptoSignature issuer_signature;    ///< Over SHA-256(key, valid_from, valid_until)
};

/// Message with the certificates that its sender has attached.
struct V2xSignedBsm {
    std::array<std::uint8_t, kMaxBsmPayloadBytes> payload;
    std::uint16_t                                 payload_len;
    V2xCertificate                                pseudonym_cert;
    V2xCertificate                                intermediate_cert;
    CryptoSignature                               bsm_signature; ///< Over SHA-256(payload)
};

/// Result of a check. The first step that fails gives the result.
enum class V2xTrustStatus : std::uint8_t {
    kTrusted              = 0U,  ///< Signatures, validity, age and content are in order
    kInvalidInput         = 1U,  ///< Wrong length
    kRootSignatureInvalid = 2U,  ///< Intermediate certificate not signed by the root
    kIntermediateExpired  = 3U,  ///< Intermediate certificate not valid at this time
    kLeafSignatureInvalid = 4U,  ///< Pseudonym certificate not signed by the intermediate one
    kLeafExpired          = 5U,  ///< Pseudonym certificate not valid at this time
    kBsmSignatureInvalid  = 6U,  ///< Message not signed by the pseudonym key
    kCryptoError          = 7U,  ///< Crypto provider fault, the check was not carried out
    kMessageStale         = 8U,  ///< Message older than the limit, for example a replay
    kMessageInFuture      = 9U,  ///< Message ahead of the own time by more than the limit
    kContentOutOfRange    = 10U  ///< Position, speed or heading outside its range
};

} // namespace v2x
} // namespace norxs

#endif // NORXS_V2X_CERTIFICATE_HPP
