// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_V2xTrustVerifier.cpp
 * @brief       Tests of the chain check with a different key at every level.
 * @project     sotif-plausibility-gate, v2x-trust-extension
 * @standards   AUTOSAR C++14, IEEE 1609.2
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "V2xFrames.hpp"
#include "norxs/V2xTrustVerifier.hpp"

using namespace norxs::v2x;
using namespace testing_support;

namespace {

constexpr std::uint32_t kNow{1500U};

/// Chain valid from 1000 to 2000 (intermediate) and from 1400 to 1600 (pseudonym).
struct Chain
{
    ChainCrypto  crypto{};
    Keys         keys{};
    V2xSignedBsm bsm{};

    Chain()
    {
        bsm.intermediate_cert = MakeCert(crypto, keys.intermediate, keys.root, 1000U, 2000U);
        bsm.pseudonym_cert    = MakeCert(crypto, keys.pseudonym, keys.intermediate, 1400U, 1600U);
        for (std::uint8_t i = 0U; i < 8U; ++i)
        {
            bsm.payload[i] = static_cast<std::uint8_t>(i + 1U);
        }
        bsm.payload_len = 8U;
        Sign(keys.pseudonym);
    }

    void Sign(const EccPublicKey& key)
    {
        bsm.bsm_signature = crypto.SignData(bsm.payload.data(), bsm.payload_len, key);
    }

    V2xTrustStatus Verify(std::uint32_t now = kNow)
    {
        V2xTrustVerifier verifier(crypto, keys.root);
        return verifier.VerifyChain(bsm, now);
    }
};

void ValidChainIsTrusted()
{
    Chain c;
    CHECK(c.Verify() == V2xTrustStatus::kTrusted);
    CHECK(c.crypto.verify_calls == 3U);
}

void LengthOfThePayloadIsChecked()
{
    Chain c;
    c.bsm.payload_len = 0U;
    CHECK(c.Verify() == V2xTrustStatus::kInvalidInput);
    c.bsm.payload_len = static_cast<std::uint16_t>(kMaxBsmPayloadBytes + 1U);
    CHECK(c.Verify() == V2xTrustStatus::kInvalidInput);
    CHECK(c.crypto.verify_calls == 0U);
    for (std::size_t const len : {std::size_t{1U}, kMaxBsmPayloadBytes}) // Shortest and longest
    {
        c.bsm.payload_len = static_cast<std::uint16_t>(len);
        c.Sign(c.keys.pseudonym);
        CHECK(c.Verify() == V2xTrustStatus::kTrusted);
    }
}

void ChangedSignaturesAreFoundAtTheirLevel()
{
    Chain a;
    a.bsm.intermediate_cert.issuer_signature[63] ^= 0x01U;
    CHECK(a.Verify() == V2xTrustStatus::kRootSignatureInvalid);
    Chain b;
    b.bsm.pseudonym_cert.issuer_signature[63] ^= 0x01U;
    CHECK(b.Verify() == V2xTrustStatus::kLeafSignatureInvalid);
    Chain c;
    c.bsm.bsm_signature[63] ^= 0x01U;
    CHECK(c.Verify() == V2xTrustStatus::kBsmSignatureInvalid);
}

void SignedFieldsCannotBeChanged()
{
    Chain a;
    a.bsm.intermediate_cert.valid_until_epoch_s += 1U;
    CHECK(a.Verify() == V2xTrustStatus::kRootSignatureInvalid);
    Chain b;
    b.bsm.pseudonym_cert.valid_from_epoch_s -= 1U;
    CHECK(b.Verify() == V2xTrustStatus::kLeafSignatureInvalid);
    Chain c;
    c.bsm.payload[7] ^= 0x01U;
    CHECK(c.Verify() == V2xTrustStatus::kBsmSignatureInvalid);
}

void EveryLevelNeedsTheKeyOfItsIssuer()
{
    // Another root
    Chain a;
    a.bsm.intermediate_cert = MakeCert(a.crypto, a.keys.intermediate, Key(0x99U), 1000U, 2000U);
    CHECK(a.Verify() == V2xTrustStatus::kRootSignatureInvalid);

    // The root signs the pseudonym directly: not the order of this chain
    Chain b;
    b.bsm.pseudonym_cert = MakeCert(b.crypto, b.keys.pseudonym, b.keys.root, 1400U, 1600U);
    CHECK(b.Verify() == V2xTrustStatus::kLeafSignatureInvalid);

    // A pseudonym issues a pseudonym
    Chain c;
    c.bsm.intermediate_cert = c.bsm.pseudonym_cert;
    c.bsm.pseudonym_cert    = MakeCert(c.crypto, Key(0x44U), c.keys.pseudonym, 1400U, 1600U);
    c.Sign(Key(0x44U));
    CHECK(c.Verify() == V2xTrustStatus::kRootSignatureInvalid);

    // The message is signed with the key of the intermediate certificate
    Chain d;
    d.Sign(d.keys.intermediate);
    CHECK(d.Verify() == V2xTrustStatus::kBsmSignatureInvalid);
}

void ValidityEndsBeforeItsLastSecond()
{
    Chain c;
    CHECK(c.Verify(1400U) == V2xTrustStatus::kTrusted);
    CHECK(c.Verify(1599U) == V2xTrustStatus::kTrusted);
    CHECK(c.Verify(1600U) == V2xTrustStatus::kLeafExpired);
    CHECK(c.Verify(1399U) == V2xTrustStatus::kLeafExpired);
    CHECK(c.Verify(2000U) == V2xTrustStatus::kIntermediateExpired);
    CHECK(c.Verify(999U) == V2xTrustStatus::kIntermediateExpired);
}

void WithoutATimeNoCertificateIsValid()
{
    Chain c;
    CHECK(c.Verify(0U) == V2xTrustStatus::kIntermediateExpired);
    // 0 is not a time, also for certificates that are valid from the first second of Unix time
    c.bsm.intermediate_cert = MakeCert(c.crypto, c.keys.intermediate, c.keys.root, 0U, 2000U);
    c.bsm.pseudonym_cert    = MakeCert(c.crypto, c.keys.pseudonym, c.keys.intermediate, 0U, 1600U);
    CHECK(c.Verify(0U) == V2xTrustStatus::kIntermediateExpired);
    CHECK(c.Verify(1U) == V2xTrustStatus::kTrusted);
}

void FaultsOfTheProviderAreReportedAsFaults()
{
    for (std::uint32_t call = 0U; call < 3U; ++call)
    {
        Chain a;
        a.crypto.fail_hash_at = call;
        CHECK(a.Verify() == V2xTrustStatus::kCryptoError);
        for (CryptoStatus const fault : {CryptoStatus::kHwFault, CryptoStatus::kNotSupported,
                                         CryptoStatus::kInternalError})
        {
            Chain b;
            b.crypto.fail_verify_at = call;
            b.crypto.verify_fault   = fault;
            CHECK(b.Verify() == V2xTrustStatus::kCryptoError);
        }
    }
    Chain c;
    c.crypto.fail_verify_at = 1U;
    c.crypto.verify_fault   = CryptoStatus::kInvalidParam; // Key not on the curve
    CHECK(c.Verify() == V2xTrustStatus::kLeafSignatureInvalid);
}

} // namespace

int main()
{
    int testsPassed = 0;
    RUN(ValidChainIsTrusted);
    RUN(LengthOfThePayloadIsChecked);
    RUN(ChangedSignaturesAreFoundAtTheirLevel);
    RUN(SignedFieldsCannotBeChanged);
    RUN(EveryLevelNeedsTheKeyOfItsIssuer);
    RUN(ValidityEndsBeforeItsLastSecond);
    RUN(WithoutATimeNoCertificateIsValid);
    RUN(FaultsOfTheProviderAreReportedAsFaults);
    (void)std::printf("%d tests passed\n", testsPassed);
    return 0;
}
