// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        V2xFrames.hpp
 * @brief       Keys, certificates and frames for the V2X tests. The bytes are written
 *              here from the description of the frame, not with the code under test.
 * @project     sotif-plausibility-gate
 * @standards   AUTOSAR C++14
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_TEST_V2X_FRAMES_HPP
#define NORXS_TEST_V2X_FRAMES_HPP

#include "ChainCrypto.hpp"
#include "norxs/V2xCertificate.hpp"

#include <vector>

namespace testing_support {

using Bytes = std::vector<std::uint8_t>;

inline void Put(Bytes& out, std::uint64_t value, unsigned bytes)
{
    for (unsigned i = 0U; i < bytes; ++i)
    {
        out.push_back(static_cast<std::uint8_t>((value >> (8U * i)) & 0xFFU));
    }
}

template <std::size_t kLen>
void Put(Bytes& out, const std::array<std::uint8_t, kLen>& value)
{
    out.insert(out.end(), value.begin(), value.end());
}

inline zzta::EccPublicKey Key(std::uint8_t value)
{
    zzta::EccPublicKey key{};
    key.fill(value);
    key[0] = 0x02U;
    return key;
}

/// One key per level.
struct Keys
{
    zzta::EccPublicKey root{Key(0x11U)};
    zzta::EccPublicKey intermediate{Key(0x22U)};
    zzta::EccPublicKey pseudonym{Key(0x33U)};
};

inline norxs::v2x::V2xCertificate MakeCert(ChainCrypto& crypto, const zzta::EccPublicKey& subject,
                                           const zzta::EccPublicKey& issuer,
                                           std::uint32_t from, std::uint32_t until)
{
    Bytes tbs;
    Put(tbs, subject);
    Put(tbs, from, 4U);
    Put(tbs, until, 4U);
    norxs::v2x::V2xCertificate cert{};
    cert.subject_public_key  = subject;
    cert.valid_from_epoch_s  = from;
    cert.valid_until_epoch_s = until;
    cert.issuer_signature    = crypto.SignData(tbs.data(), tbs.size(), issuer);
    return cert;
}

} // namespace testing_support

#endif // NORXS_TEST_V2X_FRAMES_HPP
