// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        HybridAuthGate.cpp
 * @brief       Second signature in front of the handshake engine.
 * @project     sotif-plausibility-gate, pqc-signature-extension
 * @standards   AUTOSAR C++14, ISO/SAE 21434, NIST FIPS 204 (ML-DSA)
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "norxs/HybridAuthGate.hpp"

#include <array>
#include <cstring>

namespace norxs {
namespace hybridauth {

HybridAuthGate::HybridAuthGate(PqcSignaturePlatformInterface& pqc_pal,
                               const PqcPeerEntry*            peer_table,
                               std::size_t                    peer_count) noexcept
    : pqc_pal_(pqc_pal)
    , peer_table_(peer_table)
    , peer_count_((peer_table != nullptr) ? peer_count : 0U)
{
}

const PqcSigPublicKey* HybridAuthGate::FindPeerPublicKey(const ClientId& client_id) const noexcept
{
    for (std::size_t i{0U}; i < peer_count_; ++i)
    {
        if (peer_table_[i].client_id == client_id)
        {
            return &peer_table_[i].public_key;
        }
    }
    return nullptr;
}

SpdmStatus HybridAuthGate::ProcessAuthResponse(
    SpdmProtocolEngine&     engine,
    const SpdmAuthResponse& response,
    const PqcSignature&     pqc_signature,
    SpdmSessionToken&       session_token_out) noexcept
{
    if (engine.GetState() != SpdmProtocolEngine::State::kChallengeSent)
    {
        return SpdmStatus::kInvalidState;
    }

    const PqcSigPublicKey* const public_key{FindPeerPublicKey(response.client_id)};
    if (public_key == nullptr)
    {
        engine.Revoke();
        return SpdmStatus::kSignatureInvalid;
    }

    // The same bytes as in the first signature: challenge, then client_id. The engine
    // checks that client_id is the one of the pending request.
    std::array<std::uint8_t, zzta::kNonceLen + zzta::kClientIdLen> message{};
    std::memcpy(&message[0], engine.GetPendingChallenge().data(), zzta::kNonceLen);
    std::memcpy(&message[zzta::kNonceLen], response.client_id.data(), zzta::kClientIdLen);

    const zzta::CryptoStatus status{
        pqc_pal_.Verify(*public_key, message.data(), message.size(), pqc_signature)};
    if (status != zzta::CryptoStatus::kOk)
    {
        engine.Revoke();
        return (status == zzta::CryptoStatus::kVerifyFailed) ? SpdmStatus::kSignatureInvalid
                                                             : SpdmStatus::kCryptoError;
    }

    return engine.ProcessAuthResponse(response, session_token_out);
}

} // namespace hybridauth
} // namespace norxs
