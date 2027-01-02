#include <gtest/gtest.h>

#include <sstream>

#include <snet/utils/bytes_to_number.hpp>
#include <snet/utils/print_hex.hpp>
#include <snet/utils/time.hpp>

using namespace snet;

TEST(BytesToNumberTest, NativeByteOrder)
{
    const uint8_t bytes[] = {0x01, 0x02};

    // BytesToNumber is a raw memcpy: the byte order is the native one,
    // NOT big-endian despite the wire-data callers around it
    EXPECT_EQ(0x0201u, BytesToNumber<uint16_t>(bytes, 2));
}

TEST(BytesToNumberTest, LongerInputTruncatedToTypeSize)
{
    const uint8_t bytes[] = {0xAA, 0xBB, 0xCC, 0xDD};

    EXPECT_EQ(0xBBAAu, BytesToNumber<uint16_t>(bytes, 4));
    EXPECT_EQ(0xDDCCBBAAu, BytesToNumber<uint32_t>(bytes, 4));
}

TEST(BytesToNumberTest, ShorterInputZeroExtends)
{
    const uint8_t bytes[] = {0x12};

    EXPECT_EQ(0x0012u, BytesToNumber<uint16_t>(bytes, 1));
}

TEST(PrintHexTest, MessageAndBytes)
{
    const uint8_t data[] = {0x0A, 0x0B};
    std::ostringstream os;

    utils::printHex(os, data, "msg");

    const std::string out = os.str();
    EXPECT_NE(std::string::npos, out.find("msg(2)"));
    EXPECT_NE(std::string::npos, out.find("0a 0b"));
    // row padding brings the line to 16 slots (plus the space after each byte)
    EXPECT_NE(std::string::npos, out.find("0b" + std::string(14 * 3 + 1, ' ') + "\n"));
}

TEST(PrintHexTest, PrintableColumn)
{
    uint8_t data[16];
    for (int i = 0; i < 16; ++i)
        data[i] = static_cast<uint8_t>(i);
    data[15] = 'z';
    std::ostringstream os;

    utils::printHex(os, data, {}, true);

    const std::string out = os.str();
    EXPECT_NE(std::string::npos, out.find("|...............z"));
}

TEST(PrintHexTest, EmptyInputWithMessage)
{
    std::ostringstream os;

    utils::printHex(os, nonstd::span<const uint8_t>{}, "empty");

    EXPECT_EQ("empty(0)\n", os.str());
}

TEST(PrintHexTest, StreamDecimalStateRestored)
{
    const uint8_t data[] = {0xFF};
    std::ostringstream os;

    utils::printHex(os, data, "a");
    os << 10;

    EXPECT_NE(std::string::npos, os.str().find("10"));
}

TEST(TimeUtilsTest, FormatTime)
{
    const auto t = SystemClock::from_time_t(1000000000);

    EXPECT_EQ("2001-09-09 01:46:40", FormatTime(t));
    EXPECT_EQ("2001", FormatTime(t, "%Y"));
}

TEST(TimeUtilsTest, Iso8601RoundTrip)
{
    const auto t = SystemClock::from_time_t(1000000000);

    EXPECT_EQ("2001-09-09T01:46:40Z", ToIso8601(t));

    auto parsed = FromIso8601("2001-09-09T01:46:40Z");
    ASSERT_TRUE(parsed.has_value());
    EXPECT_TRUE(*parsed == t);
}

TEST(TimeUtilsTest, FromIso8601Invalid)
{
    EXPECT_FALSE(FromIso8601("not a date").has_value());
    EXPECT_FALSE(FromIso8601("2001-09-09 01:46:40").has_value());
}

TEST(TimeUtilsTest, SystemToSteadyKeepsOffset)
{
    const auto now = SystemClock::now();

    auto steady = SystemToSteady(now);
    auto diff = std::chrono::abs(steady.time_since_epoch() - SteadyClock::now().time_since_epoch());

    EXPECT_LT(diff, std::chrono::seconds(1));
}
