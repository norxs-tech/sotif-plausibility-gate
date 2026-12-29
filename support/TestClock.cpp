// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        TestClock.cpp
 * @brief       Replacement of clock_gettime() for the test programs, see TestClock.hpp.
 * @project     sotif-plausibility-gate
 * @standards   AUTOSAR C++14, POSIX
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "TestClock.hpp"

#include <atomic>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

namespace {

std::atomic<std::uint64_t> g_nowMs{testing_support::kStartMs};
std::atomic<bool>          g_failing{false};

} // namespace

namespace testing_support {

void SetMonotonicMs(std::uint64_t ms) noexcept {
    g_nowMs.store(ms);
    g_failing.store(false);
}

void FailMonotonicClock() noexcept {
    g_failing.store(true);
}

} // namespace testing_support

// The definition in the program takes precedence over the one in the C library.
extern "C" int clock_gettime(clockid_t id, struct timespec* out) noexcept {
    if (id != CLOCK_MONOTONIC) {
        return static_cast<int>(syscall(SYS_clock_gettime, id, out));
    }
    if (g_failing.load()) {
        return -1;
    }
    std::uint64_t const now = g_nowMs.load();
    out->tv_sec  = static_cast<time_t>(now / 1000U);
    out->tv_nsec = static_cast<long>((now % 1000U) * 1000000U);
    return 0;
}
