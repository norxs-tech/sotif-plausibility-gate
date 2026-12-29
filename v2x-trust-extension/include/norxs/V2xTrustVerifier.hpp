// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        V2xTrustVerifier.hpp
 * @brief       Check of the certificate chain of a V2X message: root, intermediate
 *              certificate, pseudonym certificate, message signature. All cryptographic
 *              operations go through CryptoPlatformInterface of zonal-zero-trust-auth.
 * @project     sotif-plausibility-gate, v2x-trust-extension
 * @standards   AUTOSAR C++14, IEEE 1609.2, ISO/SAE 21434
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_V2X_TRUST_VERIFIER_HPP
#define NORXS_V2X_TRUST_VERIFIER_HPP

#include "norxs/V2xCertificate.hpp"

namespace norxs {
namespace v2x {

class V2xTrustVerifier final
{
public:
    /**
     * @param crypto_pal        Crypto provider, must outlive this object.
     * @param trusted_root_key  Public key of the root. Provisioning and change of this
     *                          key are the task of the integration.
     */
    V2xTrustVerifier(CryptoPlatformInterface& crypto_pal,
                     const EccPublicKey&      trusted_root_key) noexcept;

    ~V2xTrustVerifier() noexcept = default;

    V2xTrustVerifier(const V2xTrustVerifier&)            = delete;
    V2xTrustVerifier& operator=(const V2xTrustVerifier&) = delete;
    V2xTrustVerifier(V2xTrustVerifier&&)                 = delete;
    V2xTrustVerifier& operator=(V2xTrustVerifier&&)      = delete;

    /**
     * @brief Check the chain. The first step that fails ends the check.
     *
     * A valid chain shows that the message comes from a sender that the authority has
     * admitted. The age of the message is checked by V2xNetworkAdapter, which knows
     * where the time of the message is.
     *
     * @param now_epoch_s  Unix time. A receiver without a valid time passes 0 and
     *                     rejects every certificate.
     */
    [[gnu::warn_unused_result]] V2xTrustStatus VerifyChain(
        const V2xSignedBsm& bsm,
        std::uint32_t       now_epoch_s) noexcept;

private:
    /// @return kTrusted, if_invalid, or kCryptoError.
    [[gnu::warn_unused_result]] V2xTrustStatus VerifySignature(
        const std::uint8_t*    data,
        std::size_t            len,
        const CryptoSignature& signature,
        const EccPublicKey&    public_key,
        V2xTrustStatus         if_invalid) noexcept;

    [[gnu::warn_unused_result]] V2xTrustStatus VerifyCertificate(
        const V2xCertificate& cert,
        const EccPublicKey&   issuer_key,
        std::uint32_t         now_epoch_s,
        V2xTrustStatus        if_invalid,
        V2xTrustStatus        if_expired) noexcept;

    CryptoPlatformInterface& crypto_pal_;
    EccPublicKey             trusted_root_key_;
};

} // namespace v2x
} // namespace norxs

#endif // NORXS_V2X_TRUST_VERIFIER_HPP
