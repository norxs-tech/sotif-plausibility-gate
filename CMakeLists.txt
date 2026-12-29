# SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
cmake_minimum_required(VERSION 3.20)
project(sotif_plausibility_gate VERSION 0.3.6 LANGUAGES CXX)
# (c) 2026 norxs Technology LLC. All rights reserved.

option(SPG_BUILD_TESTS "Build the tests and the verification harness (host only)" ON)
option(SPG_SANITIZE "AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(SPG_COVERAGE "Instrumentation for gcov" OFF)
option(SPG_WARNINGS_AS_ERRORS "Treat warnings as errors" ON)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(SPG_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

# Options for the code of this repository. vendor/ is built with its own rules in its
# own repository and only compiled here.
add_library(spg_options INTERFACE)
target_compile_options(spg_options INTERFACE
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wcast-qual
    -Wold-style-cast -Wnon-virtual-dtor -Woverloaded-virtual -Wformat=2
    $<$<BOOL:${SPG_WARNINGS_AS_ERRORS}>:-Werror>)
if(SPG_COVERAGE)
    # Threads of the tests count at the same place, so the counters have to be atomic.
    target_compile_options(spg_options INTERFACE --coverage -fprofile-update=atomic -O0)
    target_link_options(spg_options INTERFACE --coverage)
endif()

# ---------------------------------------------------------------------------
# Copies of the companion repositories, see vendor/VENDORED.json
# ---------------------------------------------------------------------------

add_library(vendor_soa_gateway STATIC
    vendor/vehicle-soa-gateway/src/IpcBridge.cpp
    vendor/vehicle-soa-gateway/src/SafetyArbitrator.cpp)
target_include_directories(vendor_soa_gateway SYSTEM PUBLIC vendor/vehicle-soa-gateway/include)

add_library(vendor_zzta STATIC
    vendor/zonal-zero-trust-auth/src/SpdmProtocolEngine.cpp)
target_include_directories(vendor_zzta SYSTEM PUBLIC vendor/zonal-zero-trust-auth/include)

# ---------------------------------------------------------------------------
# Modules
# ---------------------------------------------------------------------------

add_library(sotif_gate STATIC sotif-gate/src/SotifPlausibilityGate.cpp)
target_include_directories(sotif_gate PUBLIC sotif-gate/include)
target_link_libraries(sotif_gate PUBLIC vendor_soa_gateway PRIVATE spg_options)

add_library(pqc_kem STATIC pqc-kem-extension/src/PqcKemPlatformInterface.cpp)
target_include_directories(pqc_kem PUBLIC pqc-kem-extension/include)
target_link_libraries(pqc_kem PUBLIC vendor_zzta PRIVATE spg_options)

add_library(pqc_signature STATIC
    pqc-signature-extension/src/HybridAuthGate.cpp
    pqc-signature-extension/src/PqcSignaturePlatformInterface.cpp)
target_include_directories(pqc_signature PUBLIC pqc-signature-extension/include)
target_link_libraries(pqc_signature PUBLIC vendor_zzta PRIVATE spg_options)

add_library(v2x_trust STATIC
    v2x-trust-extension/src/V2xNetworkAdapter.cpp
    v2x-trust-extension/src/V2xTrustVerifier.cpp)
target_include_directories(v2x_trust PUBLIC v2x-trust-extension/include)
target_link_libraries(v2x_trust PUBLIC vendor_soa_gateway vendor_zzta PRIVATE spg_options)

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

if(SPG_BUILD_TESTS)
    enable_testing()

    find_package(Threads REQUIRED)

    # The software crypto provider is a mock. It is linked to the tests only.
    add_library(test_crypto STATIC vendor/zonal-zero-trust-auth/src/CryptoPlatformInterface.cpp)
    target_link_libraries(test_crypto PUBLIC vendor_zzta)

    # A clock that the test sets, for the programs that depend on the time.
    add_library(test_clock OBJECT support/TestClock.cpp)
    target_include_directories(test_clock PUBLIC support)
    target_link_libraries(test_clock PRIVATE spg_options)

    function(spg_test name source)
        add_executable(${name} ${source})
        target_include_directories(${name} PRIVATE support)
        target_link_libraries(${name} PRIVATE spg_options ${ARGN})
        add_test(NAME ${name} COMMAND ${name})
    endfunction()

    spg_test(test_sotif_gate sotif-gate/tests/test_SotifPlausibilityGate.cpp sotif_gate test_clock)
    spg_test(test_sotif_threads sotif-gate/tests/test_SotifGateThreads.cpp sotif_gate test_clock
             Threads::Threads)
    spg_test(test_pqc_kem pqc-kem-extension/tests/test_PqcKemPlatformInterface.cpp pqc_kem)
    spg_test(test_hybrid_auth pqc-signature-extension/tests/test_HybridAuthGate.cpp pqc_signature test_crypto)
    spg_test(test_v2x_verifier v2x-trust-extension/tests/test_V2xTrustVerifier.cpp v2x_trust test_crypto)
    spg_test(test_v2x_adapter v2x-trust-extension/tests/test_V2xNetworkAdapter.cpp v2x_trust test_crypto)
    spg_test(verify_arbitrator formal-verification/harness/verify_safety_arbitrator.cpp vendor_soa_gateway
             test_clock)
endif()
