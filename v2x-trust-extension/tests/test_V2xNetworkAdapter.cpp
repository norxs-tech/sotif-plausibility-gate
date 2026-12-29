// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_V2xNetworkAdapter.cpp
 * @brief       Tests of the adapter from the bytes of a frame to the event.
 * @project     sotif-plausibility-gate, v2x-trust-extension
 * @standards   AUTOSAR C++14, IEEE 1609.2, SAE J2735
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * =====================================================================================
 */

#include "V2xFrames.hpp"
#include "norxs/V2xNetworkAdapter.hpp"

#include <limits>

using namespace norxs::soa;
using namespace norxs::v2x;
using namespace testing_support;

namespace {

std::uint32_t g_now{1500U};
std::uint32_t Now() { return g_now; }

struct Core
{
    std::int32_t  latitude{240500000};    // 24.05 degrees north
    std::int32_t  longitude{1214500000};  // 121.45 degrees east
    std::int16_t  speed{1500};            // 15 m/s
    std::int16_t  heading{900};           // East
    std::uint32_t time{1500U};
};

struct Setup
{
    ChainCrypto       crypto{};
    Keys              keys{};
    V2xNetworkAdapter adapter{crypto, keys.root, &Now, V2xFreshnessLimits{2U, 1U}};
    std::uint32_t     pseudonym_from{1000U};
    std::uint32_t     intermediate_from{500U};

    Setup()
    {
        g_now = 1500U;
        CHECK(adapter.Init().ok);
    }

    WireFrame Frame(const Core& core, std::uint16_t declared = 16U)
    {
        Bytes payload;
        Put(payload, static_cast<std::uint32_t>(core.latitude), 4U);
        Put(payload, static_cast<std::uint32_t>(core.longitude), 4U);
        Put(payload, static_cast<std::uint16_t>(core.speed), 2U);
        Put(payload, static_cast<std::uint16_t>(core.heading), 2U);
        Put(payload, core.time, 4U);
        CryptoSignature const signature = crypto.SignData(payload.data(), payload.size(), keys.pseudonym);
        payload.resize(kMaxBsmPayloadBytes, 0U);

        Bytes out;
        Put(out, declared, 2U);
        out.insert(out.end(), payload.begin(), payload.end());
        for (V2xCertificate const& cert :
             {MakeCert(crypto, keys.pseudonym, keys.intermediate, pseudonym_from, 2000U),
              MakeCert(crypto, keys.intermediate, keys.root, intermediate_from, 9000U)})
        {
            Put(out, cert.subject_public_key);
            Put(out, cert.valid_from_epoch_s, 4U);
            Put(out, cert.valid_until_epoch_s, 4U);
            Put(out, cert.issuer_signature);
        }
        Put(out, signature);
        CHECK(out.size() == 468U);

        WireFrame frame{};
        std::memcpy(frame.data.data(), out.data(), out.size());
        frame.length = static_cast<std::uint16_t>(out.size());
        return frame;
    }

    /// The frame is refused with this error and reason, and the event is not touched.
    void ExpectError(const WireFrame& frame, ErrorCode error, V2xTrustStatus status)
    {
        SoaEvent event{};
        event.serviceId  = 0xABCDU;
        event.payload[0] = 0x5AU;
        VoidResult const result = adapter.Deserialise(frame, event);
        CHECK(!result.ok);
        CHECK(result.error == error);
        CHECK(adapter.GetLastTrustStatus() == status);
        CHECK(event.serviceId == 0xABCDU);
        CHECK(event.payload[0] == 0x5AU);
        CHECK(event.payloadLen == 0U);
    }
};

void ValidFrameGivesAnAdvisory()
{
    Setup s;
    SoaEvent event{};
    CHECK(s.adapter.Deserialise(s.Frame(Core{}), event).ok);
    CHECK(s.adapter.GetLastTrustStatus() == V2xTrustStatus::kTrusted);
    CHECK(event.serviceId == kV2xAdvisoryServiceId);
    CHECK(event.eventId == kV2xAdvisoryEventId);
    CHECK(event.sessionId == 1500U);
    CHECK(event.payloadLen == 24U);

    Bytes expected;
    Put(expected, 240500000U, 4U);
    Put(expected, 1214500000U, 4U);
    Put(expected, 1500U, 2U);
    Put(expected, 900U, 2U);
    Put(expected, 1500U, 4U);
    zzta::Sha256Digest digest{};
    CHECK(s.crypto.ComputeSha256(s.keys.pseudonym.data(), s.keys.pseudonym.size(), digest) == zzta::CryptoStatus::kOk);
    expected.insert(expected.end(), digest.begin(), digest.begin() + 8);
    CHECK(std::memcmp(event.payload, expected.data(), expected.size()) == 0);
}

void ValuesAtTheirLimitsAreAccepted()
{
    struct Limits
    {
        std::int32_t latitude;
        std::int32_t longitude;
        std::int16_t speed;
        std::int16_t heading;
    };
    for (Limits const& limits : {Limits{-900000000, -1800000000, 0, 0},
                                 Limits{900000000, 1800000000, 32767, 3599}})
    {
        Setup s;
        Core core{};
        core.latitude  = limits.latitude;
        core.longitude = limits.longitude;
        core.speed     = limits.speed;
        core.heading   = limits.heading;
        SoaEvent event{};
        CHECK(s.adapter.Deserialise(s.Frame(core), event).ok);
        Bytes expected;
        Put(expected, static_cast<std::uint32_t>(limits.latitude), 4U);
        Put(expected, static_cast<std::uint32_t>(limits.longitude), 4U);
        Put(expected, static_cast<std::uint16_t>(limits.speed), 2U);
        Put(expected, static_cast<std::uint16_t>(limits.heading), 2U);
        CHECK(std::memcmp(event.payload, expected.data(), expected.size()) == 0);
    }
}

void LengthsAreChecked()
{
    Setup s;
    WireFrame frame = s.Frame(Core{});
    frame.length = 467U;
    s.ExpectError(frame, ErrorCode::kInvalidArgument, V2xTrustStatus::kInvalidInput);
    frame.length = 469U;
    s.ExpectError(frame, ErrorCode::kInvalidArgument, V2xTrustStatus::kInvalidInput);
    for (std::uint16_t const declared : {std::uint16_t{0U}, std::uint16_t{15U}, std::uint16_t{17U},
                                         std::uint16_t{193U}, std::uint16_t{0xFFFFU}})
    {
        s.ExpectError(s.Frame(Core{}, declared), ErrorCode::kInvalidArgument, V2xTrustStatus::kInvalidInput);
    }
    CHECK(s.crypto.verify_calls == 0U); // Refused before any cryptographic operation
}

void UntrustedChainGivesNoEvent()
{
    Setup s;
    WireFrame frame = s.Frame(Core{});
    frame.data[2U + 192U + 41U] ^= 0x01U; // Signature of the pseudonym certificate
    s.ExpectError(frame, ErrorCode::kUnauthorized, V2xTrustStatus::kLeafSignatureInvalid);
    frame = s.Frame(Core{});
    frame.data[2U] ^= 0x01U; // Latitude
    s.ExpectError(frame, ErrorCode::kUnauthorized, V2xTrustStatus::kBsmSignatureInvalid);
    g_now = 9999U;
    s.ExpectError(s.Frame(Core{}), ErrorCode::kUnauthorized, V2xTrustStatus::kIntermediateExpired);
}

void RecordedMessageIsRefusedAfterItsAge()
{
    Setup s;
    WireFrame const recorded = s.Frame(Core{});
    SoaEvent event{};
    g_now = 1502U;
    CHECK(s.adapter.Deserialise(recorded, event).ok);
    g_now = 1503U; // The certificates are valid until 2000
    s.ExpectError(recorded, ErrorCode::kUnauthorized, V2xTrustStatus::kMessageStale);
    g_now = 1499U;
    CHECK(s.adapter.Deserialise(recorded, event).ok);
    g_now = 1498U;
    s.ExpectError(recorded, ErrorCode::kUnauthorized, V2xTrustStatus::kMessageInFuture);
}

void ReceiverWithoutATimeRefusesEveryMessage()
{
    Setup s;
    s.pseudonym_from    = 0U;
    s.intermediate_from = 0U;
    Core core{};
    core.time = 0U;
    WireFrame const frame = s.Frame(core);
    SoaEvent event{};
    g_now = 1U;
    CHECK(s.adapter.Deserialise(frame, event).ok);
    g_now = 0U; // No valid time. Certificates and message would fit to it as a number.
    s.ExpectError(frame, ErrorCode::kUnauthorized, V2xTrustStatus::kIntermediateExpired);
}

void SignedValuesOutsideTheirRangeAreRefused()
{
    Setup s;
    Core c{};
    c = Core{}; c.latitude = 900000001;
    s.ExpectError(s.Frame(c), ErrorCode::kInvalidArgument, V2xTrustStatus::kContentOutOfRange);
    c = Core{}; c.latitude = std::numeric_limits<std::int32_t>::min();
    s.ExpectError(s.Frame(c), ErrorCode::kInvalidArgument, V2xTrustStatus::kContentOutOfRange);
    c = Core{}; c.longitude = 1800000001;
    s.ExpectError(s.Frame(c), ErrorCode::kInvalidArgument, V2xTrustStatus::kContentOutOfRange);
    c = Core{}; c.longitude = -1800000001;
    s.ExpectError(s.Frame(c), ErrorCode::kInvalidArgument, V2xTrustStatus::kContentOutOfRange);
    c = Core{}; c.speed = -1;
    s.ExpectError(s.Frame(c), ErrorCode::kInvalidArgument, V2xTrustStatus::kContentOutOfRange);
    c = Core{}; c.heading = -1;
    s.ExpectError(s.Frame(c), ErrorCode::kInvalidArgument, V2xTrustStatus::kContentOutOfRange);
    c = Core{}; c.heading = 3600;
    s.ExpectError(s.Frame(c), ErrorCode::kInvalidArgument, V2xTrustStatus::kContentOutOfRange);
}

void FaultOfTheProviderGivesNoEvent()
{
    for (std::uint32_t call = 0U; call < 4U; ++call) // Three signatures, one pseudonym hash
    {
        Setup s;
        WireFrame const frame = s.Frame(Core{});
        s.crypto.fail_hash_at = call;
        s.ExpectError(frame, ErrorCode::kUnknown, V2xTrustStatus::kCryptoError);
    }
}

void AdapterNeedsInitAndAClock()
{
    ChainCrypto crypto{};
    Keys        keys{};
    V2xNetworkAdapter withoutClock(crypto, keys.root, nullptr, V2xFreshnessLimits{2U, 1U});
    CHECK(withoutClock.Init().error == ErrorCode::kNullPointer);
    WireFrame frame{};
    SoaEvent  event{};
    CHECK(withoutClock.Deserialise(frame, event).error == ErrorCode::kNotInitialized);
    CHECK(withoutClock.Serialise(event, frame).error == ErrorCode::kNotInitialized);
}

void SerialisePacksAdvisoriesOnly()
{
    Setup s;
    SoaEvent event{};
    CHECK(s.adapter.Deserialise(s.Frame(Core{}), event).ok);
    WireFrame frame{};
    CHECK(s.adapter.Serialise(event, frame).ok);
    CHECK(frame.length == 24U);
    CHECK(std::memcmp(frame.data.data(), event.payload, 24U) == 0);

    SoaEvent other = event;
    other.serviceId = 1U;
    CHECK(s.adapter.Serialise(other, frame).error == ErrorCode::kInvalidArgument);
    other = event;
    other.eventId = 1U;
    CHECK(s.adapter.Serialise(other, frame).error == ErrorCode::kInvalidArgument);
    other = event;
    other.payloadLen = 23U;
    CHECK(s.adapter.Serialise(other, frame).error == ErrorCode::kInvalidArgument);
}

void RadioFunctionsBelongToTheIntegration()
{
    Setup s;
    WireFrame frame{};
    CHECK(s.adapter.Receive(frame).error == ErrorCode::kNotInitialized);
    CHECK(s.adapter.Transmit(frame).error == ErrorCode::kNotInitialized);
    CHECK(std::strcmp(s.adapter.ProtocolName(), "V2X-BSM") == 0);
}

} // namespace

int main()
{
    int testsPassed = 0;
    RUN(ValidFrameGivesAnAdvisory);
    RUN(ValuesAtTheirLimitsAreAccepted);
    RUN(LengthsAreChecked);
    RUN(UntrustedChainGivesNoEvent);
    RUN(RecordedMessageIsRefusedAfterItsAge);
    RUN(ReceiverWithoutATimeRefusesEveryMessage);
    RUN(SignedValuesOutsideTheirRangeAreRefused);
    RUN(FaultOfTheProviderGivesNoEvent);
    RUN(AdapterNeedsInitAndAClock);
    RUN(SerialisePacksAdvisoriesOnly);
    RUN(RadioFunctionsBelongToTheIntegration);
    (void)std::printf("%d tests passed\n", testsPassed);
    return 0;
}
