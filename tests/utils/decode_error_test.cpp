#include <gtest/gtest.h>

#include <snet/utils/decode_error.hpp>
#include <snet/utils/data_writer.hpp>

using namespace snet;
using namespace snet::utils;

TEST(DecodeErrorTest, CategoryAndMessages)
{
    const auto& cat = GetDecodeErrorCategory();
    EXPECT_STREQ("snet.tls.decode", cat.name());

    EXPECT_EQ("ok", cat.message(static_cast<int>(DecodeError::None)));
    EXPECT_EQ("not enough bytes", cat.message(static_cast<int>(DecodeError::NotEnoughBytes)));
    EXPECT_EQ("trailing bytes", cat.message(static_cast<int>(DecodeError::TrailingBytes)));
    EXPECT_EQ("bad length size", cat.message(static_cast<int>(DecodeError::BadLengthSize)));
    EXPECT_EQ("size not multiple of element", cat.message(static_cast<int>(DecodeError::SizeNotMultiple)));
    EXPECT_EQ("length field outside parameters", cat.message(static_cast<int>(DecodeError::LengthOutOfRange)));
    EXPECT_EQ("allocation failed", cat.message(static_cast<int>(DecodeError::AllocationFailed)));
    EXPECT_EQ("malformed message", cat.message(static_cast<int>(DecodeError::MalformedMessage)));
    EXPECT_EQ("unknown decode error", cat.message(200));
}

TEST(DecodeErrorTest, ErrorCodeConversion)
{
    const std::error_code ec = DecodeError::TrailingBytes; // implicit via is_error_code_enum
    EXPECT_EQ(static_cast<int>(DecodeError::TrailingBytes), ec.value());
    EXPECT_STREQ("snet.tls.decode", ec.category().name());
    EXPECT_EQ("trailing bytes", ec.message());
    EXPECT_TRUE(bool(ec));

    EXPECT_FALSE(static_cast<bool>(make_error_code(DecodeError::None)));

    EXPECT_TRUE(DecodeError::MalformedMessage == make_error_code(DecodeError::MalformedMessage));
}

TEST(DataWriterTest, AppendLengthAndValue)
{
    const std::vector<uint16_t> vals{0x0403, 0x0804};

    std::vector<uint8_t> buf(10, 0xEE);
    const auto written = AppendLengthAndValue<uint16_t>(
        nonstd::span<uint8_t>(buf.data(), buf.size()), vals.data(), vals.size(), 2);
    ASSERT_EQ(6u, written);
    const std::vector<uint8_t> expect{0x00, 0x04, 0x04, 0x03, 0x08, 0x04, 0xEE, 0xEE, 0xEE, 0xEE};
    EXPECT_EQ(expect, buf);

    const std::vector<uint8_t> v8{0x04, 0x03};
    std::vector<uint8_t> one(5, 0);
    EXPECT_EQ(3u, AppendLengthAndValue<uint8_t>(
        nonstd::span<uint8_t>(one.data(), one.size()), v8.data(), v8.size(), 1));
    EXPECT_EQ(std::vector<uint8_t>({0x02, 0x04, 0x03, 0, 0}), one);

    std::vector<uint8_t> three(7, 0);
    const std::vector<uint32_t> big{0x01020304};
    EXPECT_EQ(7u, AppendLengthAndValue<uint32_t>(
        nonstd::span<uint8_t>(three.data(), three.size()), big.data(), 1, 3));
    EXPECT_EQ(std::vector<uint8_t>({0x00, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04}), three);

    // empty value still writes the zero length field
    EXPECT_EQ(2u, AppendLengthAndValue<uint16_t>(
        nonstd::span<uint8_t>(buf.data(), buf.size()), nullptr, 0, 2));
    EXPECT_EQ(0x00, buf[0]);
    EXPECT_EQ(0x00, buf[1]);
}

TEST(DataWriterTest, AppendLengthAndValueFailures)
{
    const std::vector<uint16_t> vals{0x0403};
    std::vector<uint8_t> buf(10, 0xEE);

    EXPECT_EQ(kSerializationFailed, AppendLengthAndValue<uint16_t>(
        nonstd::span<uint8_t>(buf.data(), buf.size()), vals.data(), vals.size(), 0));
    EXPECT_EQ(kSerializationFailed, AppendLengthAndValue<uint16_t>(
        nonstd::span<uint8_t>(buf.data(), buf.size()), vals.data(), vals.size(), 4));

    std::vector<uint8_t> tiny(2, 0xEE);
    EXPECT_EQ(kSerializationFailed, AppendLengthAndValue<uint16_t>(
        nonstd::span<uint8_t>(tiny.data(), tiny.size()), vals.data(), vals.size(), 1));
    EXPECT_EQ(std::vector<uint8_t>({0xEE, 0xEE}), tiny); // untouched

    // 0x10000 elements of uint16 = 128 KiB does not fit a 1-byte tag
    EXPECT_EQ(kSerializationFailed, AppendLengthAndValue<uint16_t>(
        nonstd::span<uint8_t>(buf.data(), buf.size()), vals.data(), 0x10000, 1));
}
