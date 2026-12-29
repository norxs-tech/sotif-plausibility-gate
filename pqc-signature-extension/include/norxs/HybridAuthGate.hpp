// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        HybridAuthGate.hpp
 * @brief       Adds an ML-DSA-65 signature to the handshake of zonal-zero-trust-auth.
 *              A node is authenticated only if its ECDSA-P256 signature and its
 *              ML-DSA-65 signature over the same challenge are both valid.
 *
 *              The class takes the place of the call to
 *              SpdmProtocolEngine::ProcessAuthResponse(). It verifies the second
 *              signature first and passes the response on to the engine only if that
 *              signature is valid. The engine derives the session key and enters
 *              kAuthenticated after its own verification, so there is no moment in
 *              which a session exists with one valid signature only.
 *
 *              Order of the calls:
 *                1. engine.ProcessAuthRequest(request)
 *                2. send engine.GetPendingChallenge() to the node
 *                3. gate.ProcessAuthResponse(engine, response, second signature, token)
 *
 *              The challenge is taken from the engine and the key from the table of the
 *              gate. The caller supplies neither of them.
 *
 * @project     sotif-plausibility-gate, pqc-signature-extension
 * @standards   AUTOSAR C++14, ISO/SAE 21434, NIST FIPS 204 (ML-DSA)
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_HYBRID_AUTH_GATE_HPP
#define NORXS_HYBRID_AUTH_GATE_HPP

#include "zzta/PqcSignaturePlatformInterface.hpp"
#include "zzta/SpdmProtocolEngine.hpp"

#include <cstddef>

namespace norxs {
namespace hybridauth {

using zzta::ClientId;
using zzta::PqcSignature;
using zzta::PqcSignaturePlatformInterface;
using zzta::PqcSigPublicKey;
using zzta::SpdmAuthResponse;
using zzta::SpdmProtocolEngine;
using zzta::SpdmSessionToken;
using zzta::SpdmStatus;

/**
 * @brief ML-DSA-65 public key of one node, the counterpart of zzta::KnownPeerEntry.
 *        The table is provisioned and protected like the one of the engine.
 */
struct PqcPeerEntry
{
    ClientId        client_id;
    PqcSigPublicKey public_key;
};

class HybridAuthGate final
{
public:
    /**
     * @param pqc_pal     Provider of the ML-DSA-65 verification, must outlive the gate.
     * @param peer_table  Keys of the nodes, must outlive the gate. May be nullptr with
     *                    peer_count 0; no node can authenticate in this case.
     */
    HybridAuthGate(PqcSignaturePlatformInterface& pqc_pal,
                   const PqcPeerEntry*            peer_table,
                   std::size_t                    peer_count) noexcept;
    ~HybridAuthGate() noexcept = default;

    HybridAuthGate(const HybridAuthGate&)            = delete;
    HybridAuthGate& operator=(const HybridAuthGate&) = delete;
    HybridAuthGate(HybridAuthGate&&)                 = delete;
    HybridAuthGate& operator=(HybridAuthGate&&)      = delete;

    /**
     * @brief Verify both signatures over (challenge, client_id) and open the session.
     *
     * As with the engine alone, a failed verification ends the handshake: the engine is
     * in kRevoked and is released with Reset().
     *
     * @param engine             Engine in state kChallengeSent.
     * @param response           Response of the node with the ECDSA-P256 signature.
     * @param pqc_signature      ML-DSA-65 signature of the node over the same bytes.
     * @param session_token_out  Written only if the result is kOk.
     *
     * @return kOk if both signatures are valid;
     *         kInvalidState if no challenge is pending, the engine is left as it is;
     *         kSignatureInvalid if one signature is invalid or the node has no entry in
     *         the table; kCryptoError if the provider reports a fault or is not
     *         available; any other result of SpdmProtocolEngine::ProcessAuthResponse().
     */
    [[gnu::warn_unused_result]] SpdmStatus ProcessAuthResponse(
        SpdmProtocolEngine&     engine,
        const SpdmAuthResponse& response,
        const PqcSignature&     pqc_signature,
        SpdmSessionToken&       session_token_out) noexcept;

private:
    [[gnu::warn_unused_result]] const PqcSigPublicKey* FindPeerPublicKey(const ClientId& client_id) const noexcept;

    PqcSignaturePlatformInterface& pqc_pal_;
    const PqcPeerEntry*            peer_table_;
    std::size_t                    peer_count_;
};

} // namespace hybridauth
} // namespace norxs

#endif // NORXS_HYBRID_AUTH_GATE_HPP
