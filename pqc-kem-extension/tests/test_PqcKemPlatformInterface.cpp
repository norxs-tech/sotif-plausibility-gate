// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_PqcKemPlatformInterface.cpp
 * @brief       Tests of the provider without ML-KEM and of the buffer sizes.
 * @project     sotif-plausibility-gate, pqc-kem-extension
 * @standards   AUTOSAR C++14, NIST FIPS 203 (ML-KEM)
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "Check.hpp"
#include "zzta/PqcKemPlatformInterface.hpp"

using namespace zzta;

namespace {

/// FIPS 203: ek = 384 k + 32, dk = 768 k + 96, c = 32 (du k + dv), with k = 3, du = 10, dv = 4.
void SizesFollowFips203()
{
    constexpr std::size_t k{3U};
    CHECK(sizeof(PqcPublicKey) == ((384U * k) + 32U));
    CHECK(sizeof(PqcSecretKey) == ((768U * k) + 96U));
    CHECK(sizeof(PqcCiphertext) == (32U * ((10U * k) + 4U)));
    CHECK(sizeof(PqcSharedSecret) == 32U);
}

void ProviderWithoutMlKemRefusesEveryCall()
{
    UnavailablePqcKemProvider provider;
    PqcKemPlatformInterface&  kem{provider};
    PqcPublicKey    public_key{};
    PqcSecretKey    secret_key{};
    PqcCiphertext   ciphertext{};
    PqcSharedSecret secret{};
    PqcSharedSecret untouched{};
    secret.fill(0x5AU);
    untouched.fill(0x5AU);

    CHECK(kem.GenerateKeyPair(public_key, secret_key) == CryptoStatus::kNotSupported);
    CHECK(kem.Encapsulate(public_key, ciphertext, secret) == CryptoStatus::kNotSupported);
    CHECK(secret == untouched);
    CHECK(kem.Decapsulate(secret_key, ciphertext, secret) == CryptoStatus::kNotSupported);
    CHECK(secret == untouched);
}

} // namespace

int main()
{
    int testsPassed = 0;
    RUN(SizesFollowFips203);
    RUN(ProviderWithoutMlKemRefusesEveryCall);
    (void)std::printf("%d tests passed\n", testsPassed);
    return 0;
}
