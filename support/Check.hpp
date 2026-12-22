// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        Check.hpp
 * @brief       Minimal test support: a check that is active in every build type, and a
 *              runner that prints the name of each test.
 * @project     sotif-plausibility-gate
 * @standards   AUTOSAR C++14
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#ifndef NORXS_TEST_CHECK_HPP
#define NORXS_TEST_CHECK_HPP

#include <cstdio>
#include <cstdlib>

// NOLINTNEXTLINE(cppcoreguidelines-macro-usage): file and line of the caller
#define CHECK(condition)                                                              \
    do {                                                                              \
        if (!(condition)) {                                                           \
            (void)std::fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__,     \
                               #condition);                                           \
            std::exit(EXIT_FAILURE);                                                  \
        }                                                                             \
    } while (false)

// NOLINTNEXTLINE(cppcoreguidelines-macro-usage): name of the test
#define RUN(test)                                                                     \
    do {                                                                              \
        test();                                                                       \
        ++testsPassed;                                                                \
        (void)std::printf("PASS  %s\n", #test);                                       \
    } while (false)

#endif // NORXS_TEST_CHECK_HPP
