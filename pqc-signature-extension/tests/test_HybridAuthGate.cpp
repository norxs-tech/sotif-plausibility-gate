// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_HybridAuthGate.cpp
 * @brief       Tests of the handshake with two signatures, together with
 *              SpdmProtocolEngine of zonal-zero-trust-auth.
 *
 *              Neither of the two providers is secure. SoftwareCryptoProvider is the
 *              mock of zonal-zero-trust-auth. MockPqcProvider below returns a pattern of
 *              key and message, so that anybody can sign.
 *
 * @project     sotif-plausibility-gate, pqc-signature-extension
 * @standards   AUTOSAR C++14, NIST FIPS 204 (ML-DSA)
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "Check.hpp"
#include "norxs/HybridAuthGate.hpp"

#include <array>
#include <cstring>

using namespace norxs::hybridauth;
using namespace zzta;

namespace {

constexpr ClientId kNodeA{{0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U}};
constexpr ClientId kNodeB{{0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U, 0x17U, 0x18U}};

/// The one key and the salt that SoftwareCryptoProvider knows.
constexpr EccPublicKey kEccKey{{
    0x02U, 0x6BU, 0x17U, 0xD1U, 0xF2U, 0xE1U, 0x2CU, 0x42U, 0x47U, 0xF8U, 0xBCU,
    0xE6U, 0xE5U, 0x63U, 0xA4U, 0x40U, 0xF2U, 0x77U, 0x03U, 0x7DU, 0x81U, 0x2DU,
    0xEBU, 0x33U, 0xA0U, 0xF4U, 0xA1U, 0x39U, 0x45U, 0xD8U, 0x98U, 0xC2U, 0x96U}};
constexpr std::array<uint8_t, 32U> kSalt{{
    0xA3U, 0x7FU, 0x92U, 0xD1U, 0xE4U, 0x05U, 0xB8U, 0xC6U, 0x2AU, 0xF3U, 0x19U,
    0x88U, 0x4EU, 0xD7U, 0x60U, 0x3BU, 0x11U, 0xFCU, 0x22U, 0x59U, 0x87U, 0xAEU,
    0xD4U, 0xC0U, 0x53U, 0x7AU, 0xE9U, 0xB2U, 0x6EU, 0x14U, 0xF8U, 0x9DU}};
const KnownPeerEntry kEngineTable[2] = {{kNodeA, kEccKey}, {kNodeB, kEccKey}};

class MockPqcProvider final : public PqcSignaturePlatformInterface
{
public:
    CryptoStatus fault{CryptoStatus::kOk};
    uint32_t     verify_calls{0U};

    static PqcSignature Pattern(const PqcSigPublicKey& key, const uint8_t* message, std::size_t len)
    {
        PqcSignature signature{};
        for (std::size_t i{0U}; i < signature.size(); ++i)
        {
            signature[i] = static_cast<uint8_t>(key[i % key.size()] ^ message[i % len]);
        }
        return signature;
    }

    [[gnu::warn_unused_result]] CryptoStatus GenerateKeyPair(
        PqcSigPublicKey& /*public_key*/, PqcSigSecretKey& /*secret_key*/) noexcept override
    {
        return CryptoStatus::kNotSupported;
    }

    [[gnu::warn_unused_result]] CryptoStatus Sign(
        const PqcSigSecretKey& /*secret_key*/, const uint8_t* /*message*/,
        std::size_t /*message_len*/, PqcSignature& /*signature*/) noexcept override
    {
        return CryptoStatus::kNotSupported;
    }

    [[gnu::warn_unused_result]] CryptoStatus Verify(
        const PqcSigPublicKey& public_key, const uint8_t* message,
        std::size_t message_len, const PqcSignature& signature) noexcept override
    {
        ++verify_calls;
        if (fault != CryptoStatus::kOk)
        {
            return fault;
        }
        return (signature == Pattern(public_key, message, message_len)) ? CryptoStatus::kOk
                                                                       : CryptoStatus::kVerifyFailed;
    }
};

using Message = std::array<uint8_t, kNonceLen + kClientIdLen>;

Message MessageOf(const Nonce& nonce, const ClientId& client_id)
{
    Message message{};
    std::memcpy(&message[0], nonce.data(), nonce.size());
    std::memcpy(&message[kNonceLen], client_id.data(), client_id.size());
    return message;
}

struct Setup
{
    SoftwareCryptoProvider        ecc{0xC0FFEEU};
    MockPqcProvider               pqc{};
    std::array<PqcPeerEntry, 2U>  table{};
    SpdmProtocolEngine            engine{ecc, kEngineTable, 2U};
    HybridAuthGate                gate{pqc, table.data(), table.size()};
    SpdmSessionToken              token{};

    Setup()
    {
        table[0].client_id = kNodeA;
        table[0].public_key.fill(0xAAU);
        table[1].client_id = kNodeB;
        table[1].public_key.fill(0xBBU);
        token.session_key.fill(0x5AU);
    }

    void Request(const ClientId& client_id)
    {
        SpdmAuthRequest request{};
        request.client_id = client_id;
        request.version   = {{0x01U, 0x10U, 0x00U, 0x00U}};
        CHECK(engine.ProcessAuthRequest(request) == SpdmStatus::kOk);
    }

    /// Response with the signature that SoftwareCryptoProvider expects.
    SpdmAuthResponse Response(const ClientId& client_id)
    {
        Message const message = MessageOf(engine.GetPendingChallenge(), client_id);
        Sha256Digest digest{};
        CHECK(ecc.ComputeSha256(message.data(), message.size(), digest) == CryptoStatus::kOk);
        std::array<uint8_t, 64U> in{};
        Sha256Digest part{};
        SpdmAuthResponse response{};
        response.client_id = client_id;
        std::memcpy(&in[0], digest.data(), 32U);
        std::memcpy(&in[32], kSalt.data(), 32U);
        CHECK(ecc.ComputeSha256(in.data(), in.size(), part) == CryptoStatus::kOk);
        std::memcpy(&response.signature[0], part.data(), 32U);
        std::memcpy(&in[0], kSalt.data(), 32U);
        std::memcpy(&in[32], digest.data(), 32U);
        CHECK(ecc.ComputeSha256(in.data(), in.size(), part) == CryptoStatus::kOk);
        std::memcpy(&response.signature[32], part.data(), 32U);
        return response;
    }

    PqcSignature Second(const ClientId& client_id, std::size_t key) const
    {
        Message const message = MessageOf(engine.GetPendingChallenge(), client_id);
        return MockPqcProvider::Pattern(table[key].public_key, message.data(), message.size());
    }

    void ExpectNoSession(SpdmStatus status, SpdmStatus expected)
    {
        CHECK(status == expected);
        CHECK(engine.GetState() == SpdmProtocolEngine::State::kRevoked);
        SessionKey untouched{};
        untouched.fill(0x5AU);
        CHECK(token.session_key == untouched);
    }
};

void BothSignaturesOpenTheSession()
{
    Setup s;
    s.Request(kNodeB);
    CHECK(s.gate.ProcessAuthResponse(s.engine, s.Response(kNodeB), s.Second(kNodeB, 1U), s.token) == SpdmStatus::kOk);
    CHECK(s.engine.GetState() == SpdmProtocolEngine::State::kAuthenticated);
    CHECK(s.engine.GetAuthenticatedClientId() == kNodeB);
    CHECK(s.token.client_id == kNodeB);
}

void InvalidSecondSignatureGivesNoSession()
{
    Setup s;
    s.Request(kNodeA);
    PqcSignature second = s.Second(kNodeA, 0U);
    second[kMlDsa65SignatureLen - 1U] ^= 0x01U;
    SpdmAuthResponse const response = s.Response(kNodeA); // The first signature is valid
    s.ExpectNoSession(s.gate.ProcessAuthResponse(s.engine, response, second, s.token), SpdmStatus::kSignatureInvalid);
}

void InvalidFirstSignatureGivesNoSession()
{
    Setup s;
    s.Request(kNodeA);
    SpdmAuthResponse response = s.Response(kNodeA);
    response.signature[63] ^= 0x01U;
    s.ExpectNoSession(s.gate.ProcessAuthResponse(s.engine, response, s.Second(kNodeA, 0U), s.token),
                      SpdmStatus::kSignatureInvalid);
}

void SignatureOfAnotherNodeOrChallengeIsRefused()
{
    // The key of node B signs for node A.
    Setup a;
    a.Request(kNodeA);
    a.ExpectNoSession(a.gate.ProcessAuthResponse(a.engine, a.Response(kNodeA), a.Second(kNodeA, 1U), a.token),
                      SpdmStatus::kSignatureInvalid);

    // Node B answers the challenge of node A with its own, valid signatures.
    Setup b;
    b.Request(kNodeA);
    b.ExpectNoSession(b.gate.ProcessAuthResponse(b.engine, b.Response(kNodeB), b.Second(kNodeB, 1U), b.token),
                      SpdmStatus::kClientIdMismatch);

    // A second signature from an earlier handshake.
    Setup c;
    c.Request(kNodeA);
    PqcSignature const recorded = c.Second(kNodeA, 0U);
    c.engine.Reset();
    c.Request(kNodeA);
    SpdmAuthResponse const response = c.Response(kNodeA);
    c.ExpectNoSession(c.gate.ProcessAuthResponse(c.engine, response, recorded, c.token), SpdmStatus::kSignatureInvalid);
}

void NodeWithoutAnEntryIsRefused()
{
    Setup s;
    s.Request(kNodeB);
    HybridAuthGate onlyA(s.pqc, s.table.data(), 1U);
    SpdmAuthResponse const response = s.Response(kNodeB);
    PqcSignature const     second   = s.Second(kNodeB, 1U);
    s.ExpectNoSession(onlyA.ProcessAuthResponse(s.engine, response, second, s.token), SpdmStatus::kSignatureInvalid);
    CHECK(s.pqc.verify_calls == 0U);

    s.engine.Reset();
    s.Request(kNodeA);
    HybridAuthGate withoutTable(s.pqc, nullptr, 5U);
    s.ExpectNoSession(withoutTable.ProcessAuthResponse(s.engine, s.Response(kNodeA), s.Second(kNodeA, 0U), s.token),
                      SpdmStatus::kSignatureInvalid);
}

void ProviderFaultIsNotAnInvalidSignature()
{
    Setup s;
    s.pqc.fault = CryptoStatus::kHwFault;
    s.Request(kNodeA);
    s.ExpectNoSession(s.gate.ProcessAuthResponse(s.engine, s.Response(kNodeA), s.Second(kNodeA, 0U), s.token),
                      SpdmStatus::kCryptoError);
}

void WithoutAChallengeTheEngineIsNotTouched()
{
    Setup s;
    SpdmAuthResponse response{};
    PqcSignature     second{};
    CHECK(s.gate.ProcessAuthResponse(s.engine, response, second, s.token) == SpdmStatus::kInvalidState);
    CHECK(s.engine.GetState() == SpdmProtocolEngine::State::kUnauthenticated);

    // A late or forged response does not end a session.
    s.Request(kNodeA);
    CHECK(s.gate.ProcessAuthResponse(s.engine, s.Response(kNodeA), s.Second(kNodeA, 0U), s.token) == SpdmStatus::kOk);
    CHECK(s.gate.ProcessAuthResponse(s.engine, response, second, s.token) == SpdmStatus::kInvalidState);
    CHECK(s.engine.GetState() == SpdmProtocolEngine::State::kAuthenticated);
}

void BuildWithoutMlDsaAuthenticatesNobody()
{
    Setup s;
    UnavailablePqcSignatureProvider unavailable;
    PqcSigPublicKey public_key{};
    PqcSigSecretKey secret_key{};
    PqcSignature    signature{};
    uint8_t const   message[4] = {1U, 2U, 3U, 4U};
    CHECK(unavailable.GenerateKeyPair(public_key, secret_key) == CryptoStatus::kNotSupported);
    CHECK(unavailable.Sign(secret_key, message, sizeof(message), signature) == CryptoStatus::kNotSupported);
    CHECK(unavailable.Verify(public_key, message, sizeof(message), signature) == CryptoStatus::kNotSupported);

    HybridAuthGate gate(unavailable, s.table.data(), s.table.size());
    s.Request(kNodeA);
    s.ExpectNoSession(gate.ProcessAuthResponse(s.engine, s.Response(kNodeA), s.Second(kNodeA, 0U), s.token),
                      SpdmStatus::kCryptoError);
}

} // namespace

int main()
{
    int testsPassed = 0;
    RUN(BothSignaturesOpenTheSession);
    RUN(InvalidSecondSignatureGivesNoSession);
    RUN(InvalidFirstSignatureGivesNoSession);
    RUN(SignatureOfAnotherNodeOrChallengeIsRefused);
    RUN(NodeWithoutAnEntryIsRefused);
    RUN(ProviderFaultIsNotAnInvalidSignature);
    RUN(WithoutAChallengeTheEngineIsNotTouched);
    RUN(BuildWithoutMlDsaAuthenticatesNobody);
    (void)std::printf("%d tests passed\n", testsPassed);
    return 0;
}
