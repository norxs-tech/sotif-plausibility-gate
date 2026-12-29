// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        PqcSignaturePlatformInterface.hpp
 * @brief       Platform interface for ML-DSA-65 signatures (NIST FIPS 204), the
 *              companion of CryptoPlatformInterface of zonal-zero-trust-auth.
 *
 *              zonal-zero-trust-auth authenticates a node with a pinned ECDSA-P256 key.
 *              Whoever can compute the private key from the public key, for example with
 *              a sufficiently large quantum computer, can answer the challenge of any
 *              node. HybridAuthGate requires a second signature of a scheme with another
 *              mathematical basis, so that breaking one of the two is not enough.
 *
 *              ML-DSA-65 is the parameter set of security category 3, the same category
 *              as ML-KEM-768 in pqc-kem-extension. Sizes from FIPS 204: public key
 *              1952 bytes, secret key 4032 bytes, signature 3309 bytes.
 *
 * @project     sotif-plausibility-gate, pqc-signature-extension
 * @standards   AUTOSAR C++14, ISO/SAE 21434, NIST FIPS 204 (ML-DSA)
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        The integration connects the implementation of ML-DSA. The provider that
 *              is included reports kNotSupported for every call, see README.md.
 * =====================================================================================
 */

#ifndef ZZTA_PQC_SIGNATURE_PLATFORM_INTERFACE_HPP
#define ZZTA_PQC_SIGNATURE_PLATFORM_INTERFACE_HPP

#include "zzta/CryptoPlatformInterface.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace zzta {

static constexpr std::size_t kMlDsa65PublicKeyLen{1952U};
static constexpr std::size_t kMlDsa65SecretKeyLen{4032U};
static constexpr std::size_t kMlDsa65SignatureLen{3309U};

using PqcSigPublicKey = std::array<uint8_t, kMlDsa65PublicKeyLen>;
using PqcSigSecretKey = std::array<uint8_t, kMlDsa65SecretKeyLen>;
using PqcSignature    = std::array<uint8_t, kMlDsa65SignatureLen>;

/**
 * @brief ML-DSA-65 operations. A gateway needs Verify() only; key generation and
 *        signing are for the node and for provisioning.
 */
class PqcSignaturePlatformInterface
{
public:
    PqcSignaturePlatformInterface()                                                = default;
    PqcSignaturePlatformInterface(const PqcSignaturePlatformInterface&)            = delete;
    PqcSignaturePlatformInterface& operator=(const PqcSignaturePlatformInterface&) = delete;
    PqcSignaturePlatformInterface(PqcSignaturePlatformInterface&&)                 = delete;
    PqcSignaturePlatformInterface& operator=(PqcSignaturePlatformInterface&&)      = delete;
    virtual ~PqcSignaturePlatformInterface()                                       = default;

    [[gnu::warn_unused_result]] virtual CryptoStatus GenerateKeyPair(
        PqcSigPublicKey& public_key_out,
        PqcSigSecretKey& secret_key_out) noexcept = 0;

    [[gnu::warn_unused_result]] virtual CryptoStatus Sign(
        const PqcSigSecretKey& secret_key,
        const uint8_t*         message,
        std::size_t            message_len,
        PqcSignature&          signature_out) noexcept = 0;

    /**
     * @return kOk if the signature is valid, kVerifyFailed if it is not. Any other value
     *         means that the check has not been carried out.
     */
    [[gnu::warn_unused_result]] virtual CryptoStatus Verify(
        const PqcSigPublicKey& public_key,
        const uint8_t*         message,
        std::size_t            message_len,
        const PqcSignature&    signature) noexcept = 0;
};

/**
 * @brief Provider for builds without ML-DSA. Every call returns kNotSupported and does
 *        not write its outputs, so that no node can be authenticated.
 */
class UnavailablePqcSignatureProvider final : public PqcSignaturePlatformInterface
{
public:
    [[gnu::warn_unused_result]] CryptoStatus GenerateKeyPair(
        PqcSigPublicKey& public_key_out,
        PqcSigSecretKey& secret_key_out) noexcept override;

    [[gnu::warn_unused_result]] CryptoStatus Sign(
        const PqcSigSecretKey& secret_key,
        const uint8_t*         message,
        std::size_t            message_len,
        PqcSignature&          signature_out) noexcept override;

    [[gnu::warn_unused_result]] CryptoStatus Verify(
        const PqcSigPublicKey& public_key,
        const uint8_t*         message,
        std::size_t            message_len,
        const PqcSignature&    signature) noexcept override;
};

} // namespace zzta

#endif // ZZTA_PQC_SIGNATURE_PLATFORM_INTERFACE_HPP
