// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        PqcKemPlatformInterface.hpp
 * @brief       Platform interface for the key encapsulation mechanism ML-KEM-768 (NIST
 *              FIPS 203), the companion of CryptoPlatformInterface of
 *              zonal-zero-trust-auth.
 *
 *              The session key of zonal-zero-trust-auth is derived from a master secret
 *              and the public challenge, without an ephemeral key exchange. Whoever
 *              obtains the master secret can decrypt recorded traffic. A KEM is one half
 *              of the remedy. The intended use is a hybrid exchange: the shared secret
 *              of the KEM and the one of a classical exchange both enter the key
 *              derivation, so that breaking one of them is not enough. The exchange
 *              itself is not part of this repository.
 *
 *              Sizes from FIPS 203 for ML-KEM-768: encapsulation key 1184 bytes,
 *              decapsulation key 2400 bytes, ciphertext 1088 bytes, shared secret
 *              32 bytes.
 *
 * @project     sotif-plausibility-gate, pqc-kem-extension
 * @standards   AUTOSAR C++14, ISO/SAE 21434, NIST FIPS 203 (ML-KEM)
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        The implementation of ML-KEM comes from the platform. The provider that is
 *              included here refuses every call with kNotSupported, see README.md.
 * =====================================================================================
 */

#ifndef ZZTA_PQC_KEM_PLATFORM_INTERFACE_HPP
#define ZZTA_PQC_KEM_PLATFORM_INTERFACE_HPP

#include "zzta/CryptoPlatformInterface.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace zzta {

static constexpr std::size_t kMlKem768PublicKeyLen{1184U};
static constexpr std::size_t kMlKem768SecretKeyLen{2400U};
static constexpr std::size_t kMlKem768CiphertextLen{1088U};
static constexpr std::size_t kMlKem768SharedSecretLen{32U};

using PqcPublicKey    = std::array<uint8_t, kMlKem768PublicKeyLen>;
using PqcSecretKey    = std::array<uint8_t, kMlKem768SecretKeyLen>;
using PqcCiphertext   = std::array<uint8_t, kMlKem768CiphertextLen>;
using PqcSharedSecret = std::array<uint8_t, kMlKem768SharedSecretLen>;

/**
 * @brief ML-KEM-768 operations with fixed buffers. The outputs are valid only if the
 *        result is kOk.
 */
class PqcKemPlatformInterface
{
public:
    PqcKemPlatformInterface()                                          = default;
    PqcKemPlatformInterface(const PqcKemPlatformInterface&)            = delete;
    PqcKemPlatformInterface& operator=(const PqcKemPlatformInterface&) = delete;
    PqcKemPlatformInterface(PqcKemPlatformInterface&&)                 = delete;
    PqcKemPlatformInterface& operator=(PqcKemPlatformInterface&&)      = delete;
    virtual ~PqcKemPlatformInterface()                                 = default;

    /**
     * @return kOk, kNotSupported without an implementation, or kHwFault after a failure
     *         of the random number generator or the accelerator.
     */
    [[gnu::warn_unused_result]] virtual CryptoStatus GenerateKeyPair(
        PqcPublicKey& public_key_out,
        PqcSecretKey& secret_key_out) noexcept = 0;

    /**
     * @brief Create a shared secret and the ciphertext that carries it to the owner of
     *        peer_public_key.
     */
    [[gnu::warn_unused_result]] virtual CryptoStatus Encapsulate(
        const PqcPublicKey& peer_public_key,
        PqcCiphertext&      ciphertext_out,
        PqcSharedSecret&    shared_secret_out) noexcept = 0;

    /**
     * @brief Recover the shared secret from a ciphertext.
     * @note  FIPS 203 rejects implicitly: a manipulated ciphertext gives kOk and another
     *        secret. The peers have to confirm the derived key.
     */
    [[gnu::warn_unused_result]] virtual CryptoStatus Decapsulate(
        const PqcSecretKey&  secret_key,
        const PqcCiphertext& ciphertext,
        PqcSharedSecret&     shared_secret_out) noexcept = 0;
};

/**
 * @brief Provider for builds without ML-KEM. Every call returns kNotSupported and does
 *        not write its outputs.
 */
class UnavailablePqcKemProvider final : public PqcKemPlatformInterface
{
public:
    [[gnu::warn_unused_result]] CryptoStatus GenerateKeyPair(
        PqcPublicKey& public_key_out,
        PqcSecretKey& secret_key_out) noexcept override;

    [[gnu::warn_unused_result]] CryptoStatus Encapsulate(
        const PqcPublicKey& peer_public_key,
        PqcCiphertext&      ciphertext_out,
        PqcSharedSecret&    shared_secret_out) noexcept override;

    [[gnu::warn_unused_result]] CryptoStatus Decapsulate(
        const PqcSecretKey&  secret_key,
        const PqcCiphertext& ciphertext,
        PqcSharedSecret&     shared_secret_out) noexcept override;
};

} // namespace zzta

#endif // ZZTA_PQC_KEM_PLATFORM_INTERFACE_HPP
