#include <gtest/gtest.h>

#include <snet/utils/data_reader.hpp>

#include <vector>

using namespace snet::utils;

namespace
{

const std::vector<uint8_t> gBuf{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C};

} // namespace

TEST(DataReaderTest, StateAndErrors)
{
    DataReader r(nonstd::span<const uint8_t>(gBuf.data(), gBuf.size()));

    EXPECT_TRUE(r.ok());
    EXPECT_TRUE(static_cast<bool>(r));
    EXPECT_EQ(0u, r.read_so_far());
    EXPECT_EQ(12u, r.remaining_bytes());
    EXPECT_TRUE(r.has_remaining());

    r.set_error(DecodeError::TrailingBytes);
    EXPECT_FALSE(r.ok());
    EXPECT_EQ(DecodeError::TrailingBytes, r.error());

    // first error sticks
    r.set_error(DecodeError::NotEnoughBytes);
    EXPECT_EQ(DecodeError::TrailingBytes, r.error());

    EXPECT_EQ(DecodeError::TrailingBytes, r.take_error());
    EXPECT_TRUE(r.ok());

    r.set_error(DecodeError::AllocationFailed);
    const auto ec = r.take_ec();
    EXPECT_EQ(DecodeError::AllocationFailed, static_cast<DecodeError>(ec.value()));
    EXPECT_TRUE(r.ok());

    r.assert_done();
    EXPECT_EQ(DecodeError::TrailingBytes, r.error());
}

TEST(DataReaderTest, Scalars)
{
    DataReader r(nonstd::span<const uint8_t>(gBuf.data(), gBuf.size()));

    EXPECT_EQ(0x01, r.get_byte());
    EXPECT_EQ(0x0203, r.get_uint16_t());
    EXPECT_EQ(0x040506u, r.get_uint24_t());
    EXPECT_EQ(0x0708090Au, r.get_uint32_t());
    EXPECT_TRUE(r.ok());
    EXPECT_EQ(10u, r.read_so_far());

    // only 2 bytes left
    EXPECT_EQ(0x0B0C, r.get_uint16_t());
    EXPECT_TRUE(r.ok());
    EXPECT_FALSE(r.has_remaining());

    EXPECT_EQ(0, r.get_byte());
    EXPECT_EQ(DecodeError::NotEnoughBytes, r.error());
}

TEST(DataReaderTest, Uint32ShortReadSetsNoError_BUG)
{
    DataReader r(nonstd::span<const uint8_t>(gBuf.data(), 3));

    EXPECT_EQ(0u, r.get_uint32_t());
    // unlike get_byte/get_uint16_t/get_uint24_t, the short read is silent:
    // at_least_const() never records NotEnoughBytes and the offset stays put
    EXPECT_TRUE(r.ok());
    EXPECT_EQ(0u, r.read_so_far());
}

TEST(DataReaderTest, PeekDoesNotConsumeOrFail)
{
    DataReader r(nonstd::span<const uint8_t>(gBuf.data(), 1));

    EXPECT_EQ(0u, r.peek_uint16_t()); // too short: silent 0
    EXPECT_TRUE(r.ok());

    DataReader r2(nonstd::span<const uint8_t>(gBuf.data(), gBuf.size()));
    EXPECT_EQ(0x0102, r2.peek_uint16_t());
    EXPECT_EQ(0u, r2.read_so_far());
}

TEST(DataReaderTest, DiscardAndSpans)
{
    DataReader r(nonstd::span<const uint8_t>(gBuf.data(), gBuf.size()));

    r.discard_next(2);
    EXPECT_EQ(2u, r.read_so_far());

    const auto fixed = r.get_span_fixed(3);
    ASSERT_EQ(3u, fixed.size());
    EXPECT_EQ(0x03, fixed[0]);

    const auto rest = r.get_span_remaining();
    EXPECT_EQ(7u, rest.size());
    EXPECT_EQ(0x06, rest[0]);
    EXPECT_FALSE(r.has_remaining());
    EXPECT_TRUE(r.ok());

    r.discard_next(1);
    EXPECT_EQ(DecodeError::NotEnoughBytes, r.error());

    DataReader r2(nonstd::span<const uint8_t>(gBuf.data(), 2));
    EXPECT_EQ(0u, r2.get_span_fixed(3).size());
    EXPECT_EQ(DecodeError::NotEnoughBytes, r2.error());
}

TEST(DataReaderTest, GetSpanWithLimits)
{
    const std::vector<uint8_t> in{0x02, 0xAA, 0xBB, 0x00};

    DataReader r(nonstd::span<const uint8_t>(in.data(), in.size()));
    const auto s = r.get_span(1, 1, 2);
    ASSERT_EQ(2u, s.size());
    EXPECT_EQ(0xAA, s[0]);
    EXPECT_TRUE(r.ok());

    const std::vector<uint8_t> tooSmall{0x00};
    DataReader r2(nonstd::span<const uint8_t>(tooSmall.data(), tooSmall.size()));
    EXPECT_EQ(0u, r2.get_span(1, 1, 255).size());
    EXPECT_EQ(DecodeError::LengthOutOfRange, r2.error());

    const std::vector<uint8_t> tooBig{0x03, 0xAA};
    DataReader r3(nonstd::span<const uint8_t>(tooBig.data(), tooBig.size()));
    EXPECT_EQ(0u, r3.get_span(1, 1, 2).size());
    EXPECT_EQ(DecodeError::LengthOutOfRange, r3.error());

    DataReader r4(nonstd::span<const uint8_t>(in.data(), in.size()));
    EXPECT_EQ(0u, r4.get_span(0, 0, 255).size());
    EXPECT_EQ(DecodeError::BadLengthSize, r4.error());

    DataReader r5(nonstd::span<const uint8_t>(in.data(), in.size()));
    EXPECT_EQ(0u, r5.get_span(4, 0, 255).size());
    EXPECT_EQ(DecodeError::BadLengthSize, r5.error());
}

TEST(DataReaderTest, LengthAndValueConsumesBothParts)
{
    const std::vector<uint8_t> in{0x00, 0x02, 0xAA, 0xBB};

    DataReader r(nonstd::span<const uint8_t>(in.data(), in.size()));
    const auto s = r.get_span_length_and_value(2);
    ASSERT_EQ(2u, s.size());
    EXPECT_EQ(0xAA, s[0]);
    EXPECT_EQ(4u, r.read_so_far());
    r.assert_done();
    EXPECT_TRUE(r.ok());
}

TEST(DataReaderTest, StringView)
{
    const std::vector<uint8_t> in{0x05, 'h', 'e', 'l', 'l', 'o'};

    DataReader r(nonstd::span<const uint8_t>(in.data(), in.size()));
    EXPECT_EQ("hello", r.get_string_view(1, 1, 10));
    EXPECT_TRUE(r.ok());

    DataReader r2(nonstd::span<const uint8_t>(in.data(), in.size()));
    EXPECT_EQ(0u, r2.get_string_view(1, 6, 10).size());
    EXPECT_EQ(DecodeError::LengthOutOfRange, r2.error());
}

TEST(DataReaderTest, CopyIntoHelpers)
{
    DataReader r(nonstd::span<const uint8_t>(gBuf.data(), gBuf.size()));

    std::vector<uint8_t> out;
    ASSERT_TRUE(r.get_fixed_into(3, out));
    ASSERT_EQ(3u, out.size());
    EXPECT_EQ(0x01, out[0]);

    EXPECT_FALSE(r.get_tls_length_value_into(2, out)); // len 0x0405 exceeds buffer
    EXPECT_EQ(DecodeError::LengthOutOfRange, r.error());

    DataReader r2(nonstd::span<const uint8_t>(gBuf.data(), gBuf.size()));
    std::vector<uint16_t> elems;
    ASSERT_TRUE(r2.get_elem_into<uint16_t>(2, elems));
    ASSERT_EQ(2u, elems.size());
    EXPECT_EQ(0x0102, elems[0]);
    EXPECT_EQ(0x0304, elems[1]);

    EXPECT_FALSE(r2.get_elem_into<uint16_t>(100, elems));
    EXPECT_EQ(DecodeError::NotEnoughBytes, r2.error());
}

TEST(DataReaderTest, RangeInto)
{
    const std::vector<uint8_t> in{0x00, 0x04, 0x01, 0x02, 0x03, 0x04};

    DataReader r(nonstd::span<const uint8_t>(in.data(), in.size()));
    std::vector<uint16_t> v;
    ASSERT_TRUE(r.get_range_into<uint16_t>(2, 1, 10, v));
    ASSERT_EQ(2u, v.size());
    EXPECT_EQ(0x0102, v[0]);
    EXPECT_TRUE(r.ok());

    const std::vector<uint8_t> odd{0x00, 0x03, 0x01, 0x02, 0x03};
    DataReader r2(nonstd::span<const uint8_t>(odd.data(), odd.size()));
    std::vector<uint16_t> v2;
    EXPECT_FALSE(r2.get_range_into<uint16_t>(2, 0, 10, v2));
    EXPECT_EQ(DecodeError::SizeNotMultiple, r2.error());

    DataReader r3(nonstd::span<const uint8_t>(in.data(), in.size()));
    std::vector<uint16_t> v3;
    EXPECT_FALSE(r3.get_range_into<uint16_t>(2, 3, 10, v3));
    EXPECT_EQ(DecodeError::LengthOutOfRange, r3.error());
}

TEST(DataReaderTest, ReusedBufferSkipsReallocationPath)
{
    DataReader r(nonstd::span<const uint8_t>(gBuf.data(), gBuf.size()));

    std::vector<uint8_t> out(100); // capacity already covers n
    ASSERT_TRUE(r.get_fixed_into(3, out));
    EXPECT_EQ(0x01, out[0]);
    EXPECT_EQ(3u, out.size());
    EXPECT_TRUE(r.ok());
}
