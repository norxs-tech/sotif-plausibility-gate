// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        LittleEndian.hpp
 * @brief       Little endian access to byte buffers, independent of the host.
 * @project     sotif-plausibility-gate, v2x-trust-extension
 * @standards   AUTOSAR C++14
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_V2X_LITTLE_ENDIAN_HPP
#define NORXS_V2X_LITTLE_ENDIAN_HPP

#include <cstdint>

namespace norxs {
namespace v2x {

inline void WriteU16Le(std::uint16_t value, std::uint8_t* out) noexcept {
    out[0] = static_cast<std::uint8_t>(value & 0xFFU);
    out[1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
}

inline void WriteU32Le(std::uint32_t value, std::uint8_t* out) noexcept {
    WriteU16Le(static_cast<std::uint16_t>(value & 0xFFFFU), &out[0]);
    WriteU16Le(static_cast<std::uint16_t>(value >> 16U), &out[2]);
}

inline std::uint16_t ReadU16Le(const std::uint8_t* in) noexcept {
    return static_cast<std::uint16_t>(static_cast<std::uint32_t>(in[0]) |
                                      (static_cast<std::uint32_t>(in[1]) << 8U));
}

inline std::uint32_t ReadU32Le(const std::uint8_t* in) noexcept {
    return static_cast<std::uint32_t>(ReadU16Le(&in[0])) |
           (static_cast<std::uint32_t>(ReadU16Le(&in[2])) << 16U);
}

} // namespace v2x
} // namespace norxs

#endif // NORXS_V2X_LITTLE_ENDIAN_HPP
