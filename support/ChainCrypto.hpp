// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        ChainCrypto.hpp
 * @brief       Crypto provider for the V2X tests. NOT SECURE, for tests only.
 *
 *              SoftwareCryptoProvider of zonal-zero-trust-auth knows one public key. A
 *              chain check that uses the wrong key at one level would pass with it. Here
 *              a signature depends on the public key: SHA-256(digest, key), repeated to
 *              64 bytes. Every level of a chain can have its own key, and anybody can
 *              sign. The provider can also report a fault at a chosen call.
 *
 * @project     sotif-plausibility-gate
 * @standards   AUTOSAR C++14
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_TEST_CHAIN_CRYPTO_HPP
#define NORXS_TEST_CHAIN_CRYPTO_HPP

#include "Check.hpp"
#include "zzta/CryptoPlatformInterface.hpp"

#include <array>
#include <cstdint>
#include <cstring>

namespace testing_support {

class ChainCrypto final : public zzta::CryptoPlatformInterface
{
public:
    static constexpr std::uint32_t kNever{0xFFFFFFFFU};

    std::uint32_t      hash_calls{0U};
    std::uint32_t      verify_calls{0U};
    std::uint32_t      fail_hash_at{kNever};   ///< Number of the call that reports a fault
    std::uint32_t      fail_verify_at{kNever};
    zzta::CryptoStatus verify_fault{zzta::CryptoStatus::kHwFault};

    [[gnu::warn_unused_result]] zzta::CryptoStatus GenerateRandomNonce(zzta::Nonce& nonce_out) noexcept override
    {
        return software_.GenerateRandomNonce(nonce_out);
    }

    [[gnu::warn_unused_result]] zzta::CryptoStatus ComputeSha256(const uint8_t* data, std::size_t len,
                                                                 zzta::Sha256Digest& digest_out) noexcept override
    {
        if (hash_calls++ == fail_hash_at)
        {
            return zzta::CryptoStatus::kHwFault;
        }
        return software_.ComputeSha256(data, len, digest_out);
    }

    [[gnu::warn_unused_result]] zzta::CryptoStatus VerifyEccSignature(
        const zzta::Sha256Digest&    digest,
        const zzta::CryptoSignature& signature,
        const zzta::EccPublicKey&    public_key) noexcept override
    {
        if (verify_calls++ == fail_verify_at)
        {
            return verify_fault;
        }
        return (signature == Sign(digest, public_key)) ? zzta::CryptoStatus::kOk
                                                       : zzta::CryptoStatus::kVerifyFailed;
    }

    [[gnu::warn_unused_result]] zzta::CryptoStatus DeriveSessionKey(
        const zzta::Nonce& nonce, const zzta::ClientId& client_id,
        zzta::SessionKey& key_out) noexcept override
    {
        return software_.DeriveSessionKey(nonce, client_id, key_out);
    }

    /// Signature of the owner of public_key over data.
    zzta::CryptoSignature SignData(const uint8_t* data, std::size_t len, const zzta::EccPublicKey& public_key) noexcept
    {
        zzta::Sha256Digest digest{};
        CHECK(software_.ComputeSha256(data, len, digest) == zzta::CryptoStatus::kOk);
        return Sign(digest, public_key);
    }

private:
    zzta::CryptoSignature Sign(const zzta::Sha256Digest& digest, const zzta::EccPublicKey& public_key) noexcept
    {
        std::array<uint8_t, zzta::kSha256DigestLen + zzta::kEccPublicKeyLen> in{};
        std::memcpy(&in[0], digest.data(), digest.size());
        std::memcpy(&in[zzta::kSha256DigestLen], public_key.data(), public_key.size());
        zzta::Sha256Digest half{};
        CHECK(software_.ComputeSha256(in.data(), in.size(), half) == zzta::CryptoStatus::kOk);
        zzta::CryptoSignature out{};
        std::memcpy(&out[0], half.data(), half.size());
        std::memcpy(&out[zzta::kSha256DigestLen], half.data(), half.size());
        return out;
    }

    zzta::SoftwareCryptoProvider software_{0xC0FFEEU};
};

} // namespace testing_support

#endif // NORXS_TEST_CHAIN_CRYPTO_HPP
