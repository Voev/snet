#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <snet/layers/l3/ipv4_address.hpp>
#include <snet/layers/tlv.hpp>

using namespace snet::layers;

namespace snet::layers
{
// Defined in src/layers/tlv.cpp but not declared in any public header
size_t hexStringToByteArray(const std::string& hexString, uint8_t* resultByteArr,
                            size_t resultByteArrSize);
} // namespace snet::layers

namespace
{

// TLV record with 1-byte type and 1-byte length (IPv6 option style layout)
class ByteTLVRecord : public TLVRecord<uint8_t, uint8_t>
{
public:
    explicit ByteTLVRecord(uint8_t* rawData)
        : TLVRecord(rawData)
    {
    }

    size_t getTotalSize() const override
    {
        if (m_Data == nullptr)
            return 0;

        return sizeof(uint8_t) + sizeof(uint8_t) + m_Data->recordLen;
    }

    size_t getDataSize() const override
    {
        if (m_Data == nullptr)
            return 0;

        return m_Data->recordLen;
    }
};

// TLV record with 2-byte type and 2-byte length
class ShortTLVRecord : public TLVRecord<uint16_t, uint16_t>
{
public:
    explicit ShortTLVRecord(uint8_t* rawData)
        : TLVRecord(rawData)
    {
    }

    size_t getTotalSize() const override
    {
        if (m_Data == nullptr)
            return 0;

        return 2 * sizeof(uint16_t) + m_Data->recordLen;
    }

    size_t getDataSize() const override
    {
        if (m_Data == nullptr)
            return 0;

        return m_Data->recordLen;
    }
};

// Concrete builder exposing the protected base state
class ByteTLVOptionBuilder : public TLVRecordBuilder
{
public:
    ByteTLVOptionBuilder(uint8_t optType, const uint8_t* optValue, uint8_t optValueLen)
        : TLVRecordBuilder(optType, optValue, optValueLen)
    {
    }

    explicit ByteTLVOptionBuilder(uint8_t optType, uint8_t optValue)
        : TLVRecordBuilder(optType, optValue)
    {
    }

    explicit ByteTLVOptionBuilder(uint8_t optType, uint16_t optValue)
        : TLVRecordBuilder(optType, optValue)
    {
    }

    explicit ByteTLVOptionBuilder(uint8_t optType, uint32_t optValue)
        : TLVRecordBuilder(optType, optValue)
    {
    }

    ByteTLVOptionBuilder(uint8_t optType, const IPv4Address& optValue)
        : TLVRecordBuilder(optType, optValue)
    {
    }

    ByteTLVOptionBuilder(uint8_t optType, const std::string& optValue, bool valueIsHex = false)
        : TLVRecordBuilder(optType, optValue, valueIsHex)
    {
    }

    ByteTLVOptionBuilder(const ByteTLVOptionBuilder& other)
        : TLVRecordBuilder(other)
    {
    }

    ByteTLVOptionBuilder& operator=(const ByteTLVOptionBuilder& other)
    {
        TLVRecordBuilder::operator=(other);
        return *this;
    }

    uint32_t getRecType() const
    {
        return m_RecType;
    }

    size_t getRecValueLen() const
    {
        return m_RecValueLen;
    }

    std::vector<uint8_t> getRecValue() const
    {
        if (m_RecValue == nullptr)
            return {};

        return std::vector<uint8_t>(m_RecValue, m_RecValue + m_RecValueLen);
    }

    const uint8_t* recValuePtr() const
    {
        return m_RecValue;
    }
};

} // namespace

TEST(TlvHexTest, ValidHexString)
{
    uint8_t buf[8] = {};
    EXPECT_EQ(2u, hexStringToByteArray("0a1B", buf, sizeof(buf)));
    EXPECT_EQ(0x0A, buf[0]);
    EXPECT_EQ(0x1B, buf[1]);
}

TEST(TlvHexTest, OddLengthReturnsZero)
{
    uint8_t buf[8] = {};
    EXPECT_EQ(0u, hexStringToByteArray("0a1", buf, sizeof(buf)));
}

TEST(TlvHexTest, InvalidCharReturnsZeroAndClearsFirstByte)
{
    uint8_t buf[8] = {0xff, 0xff, 0xff, 0xff};
    EXPECT_EQ(0u, hexStringToByteArray("0g", buf, sizeof(buf)));
    EXPECT_EQ(0, buf[0]);
}

TEST(TlvHexTest, LongerThanBufferIsTruncated)
{
    uint8_t buf[3] = {};
    EXPECT_EQ(3u, hexStringToByteArray("0102030405", buf, sizeof(buf)));
    EXPECT_EQ(0x01, buf[0]);
    EXPECT_EQ(0x02, buf[1]);
    EXPECT_EQ(0x03, buf[2]);
}

TEST(TlvBuilderTest, ByteArrayValue)
{
    const uint8_t value[] = {0xDE, 0xAD};
    ByteTLVOptionBuilder builder(0x21, value, 2);

    EXPECT_EQ(0x21u, builder.getRecType());
    EXPECT_EQ(2u, builder.getRecValueLen());
    EXPECT_EQ((std::vector<uint8_t>{0xDE, 0xAD}), builder.getRecValue());
}

TEST(TlvBuilderTest, OneByteValue)
{
    ByteTLVOptionBuilder builder(0x11, static_cast<uint8_t>(0x7F));

    EXPECT_EQ(0x11u, builder.getRecType());
    EXPECT_EQ(1u, builder.getRecValueLen());
    EXPECT_EQ((std::vector<uint8_t>{0x7F}), builder.getRecValue());
}

TEST(TlvBuilderTest, TwoByteValueIsBigEndian)
{
    ByteTLVOptionBuilder builder(0x12, static_cast<uint16_t>(0x1234));

    EXPECT_EQ(2u, builder.getRecValueLen());
    EXPECT_EQ((std::vector<uint8_t>{0x12, 0x34}), builder.getRecValue());
}

TEST(TlvBuilderTest, FourByteValueIsBigEndian)
{
    ByteTLVOptionBuilder builder(0x13, static_cast<uint32_t>(0x01020304));

    EXPECT_EQ(4u, builder.getRecValueLen());
    EXPECT_EQ((std::vector<uint8_t>{0x01, 0x02, 0x03, 0x04}), builder.getRecValue());
}

TEST(TlvBuilderTest, IPv4AddressValue)
{
    IPv4Address addr(std::string("192.168.1.1"));
    ByteTLVOptionBuilder builder(0x14, addr);

    uint32_t hostValue = addr.toHost();
    std::vector<uint8_t> expected(sizeof(hostValue));
    memcpy(expected.data(), &hostValue, sizeof(hostValue));

    EXPECT_EQ(4u, builder.getRecValueLen());
    EXPECT_EQ(expected, builder.getRecValue());
}

TEST(TlvBuilderTest, PlainStringValue)
{
    ByteTLVOptionBuilder builder(0x15, std::string("hello"));

    EXPECT_EQ(0x15u, builder.getRecType());
    EXPECT_EQ(5u, builder.getRecValueLen());
    EXPECT_EQ((std::vector<uint8_t>{'h', 'e', 'l', 'l', 'o'}), builder.getRecValue());
}

TEST(TlvBuilderTest, HexStringValue)
{
    ByteTLVOptionBuilder builder(0x16, std::string("48656C6C6F"), true);

    EXPECT_EQ(5u, builder.getRecValueLen());
    EXPECT_EQ((std::vector<uint8_t>{0x48, 'e', 'l', 'l', 'o'}), builder.getRecValue());
}

TEST(TlvBuilderTest, InvalidHexStringLeavesEmptyRecord)
{
    ByteTLVOptionBuilder builder(0x17, std::string("zz"), true);

    EXPECT_EQ(0u, builder.getRecType());
    EXPECT_EQ(0u, builder.getRecValueLen());
    EXPECT_TRUE(builder.getRecValue().empty());
}

TEST(TlvBuilderTest, CopyIsDeep)
{
    const uint8_t value[] = {0x01, 0x02, 0x03};
    ByteTLVOptionBuilder original(0x31, value, 3);
    ByteTLVOptionBuilder copy(original);

    EXPECT_EQ(original.getRecType(), copy.getRecType());
    EXPECT_EQ(original.getRecValue(), copy.getRecValue());
    ASSERT_NE(nullptr, original.recValuePtr());
    EXPECT_NE(original.recValuePtr(), copy.recValuePtr());
}

TEST(TlvBuilderTest, AssignmentCopiesData)
{
    ByteTLVOptionBuilder source(0x32, std::string("abc"));
    ByteTLVOptionBuilder target(0x99, static_cast<uint8_t>(0x00));

    target = source;

    EXPECT_EQ(0x32u, target.getRecType());
    EXPECT_EQ((std::vector<uint8_t>{'a', 'b', 'c'}), target.getRecValue());
}

TEST(TlvRecordTest, CanAssign)
{
    uint8_t buf[] = {0x01, 0x02, 'a', 'b'};

    EXPECT_FALSE(ByteTLVRecord::canAssign(nullptr, sizeof(buf)));
    EXPECT_FALSE(ByteTLVRecord::canAssign(buf, 1));
    EXPECT_TRUE(ByteTLVRecord::canAssign(buf, 2));
    EXPECT_FALSE(ShortTLVRecord::canAssign(buf, 3));
    EXPECT_TRUE(ShortTLVRecord::canAssign(buf, 4));
}

TEST(TlvRecordTest, BasicAccessors)
{
    uint8_t buf[] = {0x02, 0x04, 'a', 'b', 'c', 'd'};
    ByteTLVRecord record(buf);

    EXPECT_FALSE(record.isNull());
    EXPECT_TRUE(record.isNotNull());
    EXPECT_EQ(0x02, record.getType());
    EXPECT_EQ(4u, record.getDataSize());
    EXPECT_EQ(6u, record.getTotalSize());
    EXPECT_EQ(buf, record.getRecordBasePtr());
}

TEST(TlvRecordTest, NullRecord)
{
    ByteTLVRecord record(nullptr);

    EXPECT_TRUE(record.isNull());
    EXPECT_FALSE(record.isNotNull());
    EXPECT_EQ(0, record.getType());
    EXPECT_EQ(0u, record.getTotalSize());
    EXPECT_EQ(0u, record.getDataSize());
    EXPECT_EQ(nullptr, record.getValue());
}

TEST(TlvRecordTest, ShortRecordAccessors)
{
    // recordType/recordLen are read as native (little-endian) integers
    uint8_t buf[] = {0x01, 0x00, 0x02, 0x00, 'x', 'y'};
    ShortTLVRecord record(buf);

    EXPECT_EQ(0x01, record.getType());
    EXPECT_EQ(2u, record.getDataSize());
    EXPECT_EQ(6u, record.getTotalSize());
}

TEST(TlvRecordTest, CopySharesPointerAndComparesEqual)
{
    uint8_t buf[] = {0x02, 0x02, 'a', 'b'};
    ByteTLVRecord record(buf);
    ByteTLVRecord copy(record);

    EXPECT_EQ(record.getRecordBasePtr(), copy.getRecordBasePtr());
    EXPECT_TRUE(record == copy);
    EXPECT_FALSE(record != copy);

    ByteTLVRecord assigned(nullptr);
    assigned = record;
    EXPECT_TRUE(assigned == record);
}

TEST(TlvRecordTest, EqualityOverIdenticalBuffers)
{
    uint8_t buf1[] = {0x02, 0x02, 'a', 'b'};
    uint8_t buf2[] = {0x02, 0x02, 'a', 'b'};
    ByteTLVRecord rec1(buf1);
    ByteTLVRecord rec2(buf2);

    EXPECT_TRUE(rec1 == rec2);

    buf2[3] = 'c';
    EXPECT_TRUE(rec1 != rec2);
}

TEST(TlvRecordTest, InequalityOnDifferentTotalSize)
{
    uint8_t buf1[] = {0x02, 0x02, 'a', 'b'};
    uint8_t buf2[] = {0x02, 0x03, 'a', 'b', 'c'};
    ByteTLVRecord rec1(buf1);
    ByteTLVRecord rec2(buf2);

    EXPECT_TRUE(rec1 != rec2);
}

TEST(TlvReaderTest, IterateRecords)
{
    uint8_t buf[] = {0x01, 0x02, 'A', 'B', 0x02, 0x01, 'C', 0x03, 0x00};
    TLVRecordReader<ByteTLVRecord> reader;

    ByteTLVRecord first = reader.getFirstTLVRecord(buf, sizeof(buf));
    ASSERT_FALSE(first.isNull());
    EXPECT_EQ(0x01, first.getType());

    ByteTLVRecord second = reader.getNextTLVRecord(first, buf, sizeof(buf));
    ASSERT_FALSE(second.isNull());
    EXPECT_EQ(0x02, second.getType());

    ByteTLVRecord third = reader.getNextTLVRecord(second, buf, sizeof(buf));
    ASSERT_FALSE(third.isNull());
    EXPECT_EQ(0x03, third.getType());
    EXPECT_EQ(0u, third.getDataSize());

    ByteTLVRecord fourth = reader.getNextTLVRecord(third, buf, sizeof(buf));
    EXPECT_TRUE(fourth.isNull());
}

TEST(TlvReaderTest, FindByType)
{
    uint8_t buf[] = {0x01, 0x01, 'A', 0x02, 0x01, 'B'};
    TLVRecordReader<ByteTLVRecord> reader;

    ByteTLVRecord found = reader.getTLVRecord(0x02, buf, sizeof(buf));
    ASSERT_FALSE(found.isNull());
    EXPECT_EQ(0x02, found.getType());

    EXPECT_TRUE(reader.getTLVRecord(0x09, buf, sizeof(buf)).isNull());
}

TEST(TlvReaderTest, CountAndCache)
{
    uint8_t buf[] = {0x01, 0x01, 'A', 0x02, 0x01, 'B', 0x03, 0x00};
    TLVRecordReader<ByteTLVRecord> reader;

    EXPECT_EQ(3u, reader.getTLVRecordCount(buf, sizeof(buf)));
    EXPECT_EQ(3u, reader.getTLVRecordCount(buf, sizeof(buf)));

    reader.changeTLVRecordCount(2);
    EXPECT_EQ(5u, reader.getTLVRecordCount(buf, sizeof(buf)));
}

TEST(TlvReaderTest, OutOfBoundsRecordYieldsNull)
{
    // Declared length exceeds the remaining buffer
    uint8_t buf[] = {0x01, 0x0A, 'A', 'B'};
    TLVRecordReader<ByteTLVRecord> reader;

    EXPECT_TRUE(reader.getFirstTLVRecord(buf, sizeof(buf)).isNull());
    EXPECT_EQ(0u, reader.getTLVRecordCount(buf, sizeof(buf)));
}

TEST(TlvReaderTest, EmptyStreamYieldsNull)
{
    TLVRecordReader<ByteTLVRecord> reader;

    EXPECT_TRUE(reader.getFirstTLVRecord(nullptr, 0).isNull());
    EXPECT_EQ(0u, reader.getTLVRecordCount(nullptr, 0));
}
