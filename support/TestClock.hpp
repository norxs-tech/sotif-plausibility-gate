// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        TestClock.hpp
 * @brief       CLOCK_MONOTONIC under the control of a test. The gate and the safety
 *              arbitrator read this clock. A test program that is linked with TestClock.cpp
 *              gets a clock that stands still and moves on request only, so that no result
 *              depends on the load of the host.
 * @project     sotif-plausibility-gate
 * @standards   AUTOSAR C++14, POSIX
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_TEST_CLOCK_HPP
#define NORXS_TEST_CLOCK_HPP

#include <cstdint>

namespace testing_support {

/// Time at the start of a test program: one hour.
constexpr std::uint64_t kStartMs{3600000U};

/// Set the time. The clock works again if it has failed.
void SetMonotonicMs(std::uint64_t ms) noexcept;

/// clock_gettime() returns an error until the next SetMonotonicMs().
void FailMonotonicClock() noexcept;

} // namespace testing_support

#endif // NORXS_TEST_CLOCK_HPP
