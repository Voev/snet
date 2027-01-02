#include <gtest/gtest.h>

#include <cstdlib>

#include <snet/layers/timestamp.hpp>

using snet::layers::Timestamp;

namespace
{

// Pin the timezone so that the localtime_r-based formats are deterministic.
// Must be called before any strftime/put_time evaluation in the process.
void useUtcTimezone()
{
    setenv("TZ", "UTC", 1);
    tzset();
}

// 2001-09-09 01:46:40 UTC
constexpr time_t kEpochSec = 1000000000;

Timestamp makeTimestamp()
{
    timeval tv;
    tv.tv_sec = kEpochSec;
    tv.tv_usec = 123456;
    return Timestamp{tv};
}

Timestamp makeNanoTimestamp()
{
    timespec ts;
    ts.tv_sec = kEpochSec;
    ts.tv_nsec = 123456789;
    return Timestamp{ts};
}

} // namespace

TEST(TimestampTest, FromTimevalAccessors)
{
    timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 3;
    Timestamp ts{tv};

    EXPECT_EQ(2, ts.seconds());
    EXPECT_EQ(3, ts.microseconds());
    EXPECT_EQ(3000, ts.nanoseconds());
    EXPECT_EQ(2000003, ts.totalMicroseconds());
    EXPECT_EQ(2000003000, ts.totalNanoseconds());
}

TEST(TimestampTest, FromTimespecAccessors)
{
    timespec ts_spec;
    ts_spec.tv_sec = 1;
    ts_spec.tv_nsec = 1500000;
    Timestamp ts{ts_spec};

    EXPECT_EQ(1, ts.seconds());
    EXPECT_EQ(1500, ts.microseconds());
    EXPECT_EQ(1500000, ts.nanoseconds());
}

TEST(TimestampTest, FromChronoDuration)
{
    Timestamp ts{std::chrono::milliseconds(1500)};

    EXPECT_EQ(1, ts.seconds());
    EXPECT_EQ(500000, ts.microseconds());
}

TEST(TimestampTest, DefaultIsZero)
{
    Timestamp ts;

    EXPECT_EQ(0, ts.seconds());
    EXPECT_EQ(0, ts.microseconds());
    EXPECT_EQ(0, ts.totalNanoseconds());
}

TEST(TimestampTest, ChronoConversions)
{
    timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 3;
    Timestamp ts{tv};

    EXPECT_EQ(std::chrono::microseconds(2000003),
              static_cast<std::chrono::microseconds>(ts));
    EXPECT_EQ(std::chrono::nanoseconds(2000003000),
              static_cast<std::chrono::nanoseconds>(ts));
    EXPECT_EQ(std::chrono::nanoseconds(2000003000), ts.duration());
}

TEST(TimestampTest, Comparisons)
{
    Timestamp a{std::chrono::seconds(1)};
    Timestamp b{std::chrono::seconds(2)};

    EXPECT_TRUE(a < b);
    EXPECT_TRUE(b > a);
    EXPECT_TRUE(a != b);
    EXPECT_TRUE(a == Timestamp{std::chrono::seconds(1)});
}

TEST(TimestampTest, ToTimePoint)
{
    Timestamp ts{std::chrono::seconds(5)};

    auto tp = ts.toTimePoint<std::chrono::system_clock>();
    EXPECT_EQ(std::chrono::seconds(5), tp.time_since_epoch());
}

TEST(TimestampTest, ClockFactories)
{
    auto real = Timestamp::clockRealtime();
    auto current = Timestamp::currentTime();

    EXPECT_GT(real.seconds(), 1600000000);
    EXPECT_LT(std::abs(real.totalNanoseconds() - current.totalNanoseconds()), 5000000000);

    auto mono = Timestamp::clockMonotonic();
    EXPECT_GE(mono.totalNanoseconds(), 0);
}

TEST(TimestampTest, UnixFormat)
{
    EXPECT_EQ("1000000000.123456",
              makeTimestamp().toString(Timestamp::Format::Unix));
}

TEST(TimestampTest, UnixFormatLosesMicrosecondPadding_BUG)
{
    // BUG (src/layers/timestamp.cpp unixFormat): std::to_string is used for
    // the microseconds part, so 1 microsecond prints as ".1" instead of
    // ".000001"
    timeval tv;
    tv.tv_sec = kEpochSec;
    tv.tv_usec = 1;

    EXPECT_EQ("1000000000.1", Timestamp{tv}.toString(Timestamp::Format::Unix));
}

TEST(TimestampTest, Iso8601Format)
{
    EXPECT_EQ("2001-09-09T01:46:40.123456Z",
              makeTimestamp().toString(Timestamp::Format::ISO8601));
}

TEST(TimestampTest, DefaultFormatUsesLocalTime)
{
    useUtcTimezone();

    EXPECT_EQ("2001-09-09 01:46:40.123456",
              makeTimestamp().toString());
}

TEST(TimestampTest, HumanReadableAndLogFormats)
{
    useUtcTimezone();

    EXPECT_EQ("2001-09-09 01:46:40",
              makeTimestamp().toString(Timestamp::Format::HumanReadable));
    EXPECT_EQ("[2001-09-09 01:46:40.123456]",
              makeTimestamp().toString(Timestamp::Format::LogFormat));
}

TEST(TimestampTest, FullPrecisionFormat)
{
    useUtcTimezone();

    EXPECT_EQ("2001-09-09 01:46:40.123456789",
              makeNanoTimestamp().toString(Timestamp::Format::FullPrecision));
}

TEST(TimestampTest, CustomFormat)
{
    useUtcTimezone();

    EXPECT_EQ("2001-09-09 01:46:40.123456",
              makeTimestamp().toString("%Y-%m-%d %H:%M:%S.%f"));
    EXPECT_EQ("123456789", makeNanoTimestamp().toString("%n"));
    EXPECT_EQ("2001%", makeNanoTimestamp().toString("%Y%%"));
}
