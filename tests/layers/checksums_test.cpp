#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include <casket/utils/endianness.hpp>

#include <snet/layers/checksums.hpp>
#include <snet/layers/l3/ipv4_address.hpp>
#include <snet/layers/l3/ipv6_address.hpp>

using namespace snet::layers;
using casket::be_to_host;

namespace
{

// Independent RFC 1071 reference implementation over one contiguous buffer.
uint16_t naiveOnesComplement(const std::vector<uint8_t>& bytes)
{
    uint32_t sum = 0;
    size_t i = 0;
    for (; i + 1 < bytes.size(); i += 2)
        sum += (static_cast<uint32_t>(bytes[i]) << 8) | bytes[i + 1];
    if (i < bytes.size())
        sum += static_cast<uint32_t>(bytes[i]) << 8;

    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);

    return static_cast<uint16_t>(~sum);
}

std::vector<uint8_t> toBytes(std::string_view s)
{
    return std::vector<uint8_t>(s.begin(), s.end());
}

} // namespace

namespace snet::layers
{
class ChecksumsTest : public ::testing::Test
{
};

TEST_F(ChecksumsTest, MatchesRfc1071Reference)
{
    const std::vector<uint8_t> data{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};

    const ByteSpan buf{data};
    const ByteSpanVec vec{&buf, 1};

    EXPECT_EQ(be_to_host(computeChecksum(vec)), naiveOnesComplement(data));
}

TEST_F(ChecksumsTest, OddLengthSingleBuffer)
{
    const std::vector<uint8_t> data{0xaa, 0xbb, 0xcc, 0xdd, 0xee};

    const ByteSpan buf{data};
    const ByteSpanVec vec{&buf, 1};

    EXPECT_EQ(be_to_host(computeChecksum(vec)), naiveOnesComplement(data));
}

TEST_F(ChecksumsTest, SelfCheckProperty)
{
    std::vector<uint8_t> data = toBytes("The quick brown fox jumps over the lazy dog!");

    const uint16_t csum = naiveOnesComplement(data);
    data.push_back(static_cast<uint8_t>(csum >> 8));
    data.push_back(static_cast<uint8_t>(csum & 0xff));

    const ByteSpan withCsum{data};
    const ByteSpanVec vec2{&withCsum, 1};
    EXPECT_EQ(computeChecksum(vec2), 0);
}

TEST_F(ChecksumsTest, EmptyInputYieldsAllOnes)
{
    EXPECT_EQ(computeChecksum(ByteSpanVec{}), 0xffff);
}

TEST_F(ChecksumsTest, EvenSizedBuffersEqualSingleBuffer)
{
    const std::vector<uint8_t> data{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    const std::vector<uint8_t> first(data.begin(), data.begin() + 4);
    const std::vector<uint8_t> second(data.begin() + 4, data.end());

    const ByteSpan whole{data};
    const ByteSpanVec wholeVec{&whole, 1};

    const std::array<ByteSpan, 2> parts{ByteSpan{first}, ByteSpan{second}};

    EXPECT_EQ(computeChecksum(wholeVec), computeChecksum(ByteSpanVec{parts}));
}

TEST_F(ChecksumsTest, PseudoHdrIpv4MatchesManualLayout)
{
    const auto src = IPAddress(IPv4Address("192.168.1.10"));
    const auto dst = IPAddress(IPv4Address("10.0.0.5"));
    const std::vector<uint8_t> payload = toBytes("HELLO");

    std::vector<uint8_t> ph;
    ph.insert(ph.end(), src.asData(), src.asData() + 4);
    ph.insert(ph.end(), dst.asData(), dst.asData() + 4);
    ph.push_back(0);
    ph.push_back(6); // TCP
    ph.push_back(static_cast<uint8_t>(payload.size() >> 8));
    ph.push_back(static_cast<uint8_t>(payload.size() & 0xff));
    ph.insert(ph.end(), payload.begin(), payload.end());

    EXPECT_EQ(be_to_host(computePseudoHdrChecksum(payload, 4, 6, src, dst)), naiveOnesComplement(ph));
}

TEST_F(ChecksumsTest, PseudoHdrIpv6MatchesManualLayout)
{
    const auto src = IPAddress(IPv6Address("2001:db8::1"));
    const auto dst = IPAddress(IPv6Address("2001:db8::2"));
    const std::vector<uint8_t> payload = toBytes("HI");

    const auto& src6 = src.toIPv6();
    const auto& dst6 = dst.toIPv6();

    std::vector<uint8_t> ph;
    ph.insert(ph.end(), src6.begin(), src6.end());
    ph.insert(ph.end(), dst6.begin(), dst6.end());
    ph.insert(ph.end(), {0, 0, 0, static_cast<uint8_t>(payload.size())});
    ph.insert(ph.end(), {0, 0, 0, 6});
    ph.insert(ph.end(), payload.begin(), payload.end());

    EXPECT_EQ(be_to_host(computePseudoHdrChecksum(payload, 6, 6, src, dst)), naiveOnesComplement(ph));
}

TEST_F(ChecksumsTest, PseudoHdrFamilyMismatchProducesDifferentChecksums)
{
    const auto v4src = IPAddress(IPv4Address("10.0.0.1"));
    const auto v4dst = IPAddress(IPv4Address("10.0.0.2"));
    const std::vector<uint8_t> payload = toBytes("XYZ");

    const uint16_t v4 = computePseudoHdrChecksum(payload, 4, 6, v4src, v4dst);
    const uint16_t noProto = computePseudoHdrChecksum(payload, 4, 17, v4src, v4dst);
    EXPECT_NE(v4, noProto);
}

TEST_F(ChecksumsTest, PseudoHdrUnknownFamilyReturnsZero)
{
    const auto src = IPAddress(IPv4Address("10.0.0.1"));
    const auto dst = IPAddress(IPv4Address("10.0.0.2"));
    const std::vector<uint8_t> payload = toBytes("XYZ");

    EXPECT_EQ(computePseudoHdrChecksum(payload, 5, 6, src, dst), 0);
}

TEST_F(ChecksumsTest, FnvKnownVectors)
{
    EXPECT_EQ(fnvHash(ByteSpan{}), 0x811c9dc5u);

    const std::string one = "a";
    const std::string foobar = "foobar";
    EXPECT_EQ(fnvHash(ByteSpan{reinterpret_cast<const uint8_t*>(one.data()), one.size()}), 0xe40c292cu);
    EXPECT_EQ(fnvHash(ByteSpan{reinterpret_cast<const uint8_t*>(foobar.data()), foobar.size()}), 0xbf9cf968u);
}

TEST_F(ChecksumsTest, FnvMultiBufferEqualsConcatenated)
{
    const std::string whole = "foobar";
    const std::string first = "foo";
    const std::string second = "bar";

    const std::array<ByteSpan, 2> parts{
        ByteSpan{reinterpret_cast<const uint8_t*>(first.data()), first.size()},
        ByteSpan{reinterpret_cast<const uint8_t*>(second.data()), second.size()}};

    EXPECT_EQ(fnvHash(ByteSpanVec{parts}), fnvHash(ByteSpan{reinterpret_cast<const uint8_t*>(whole.data()),
                                                           whole.size()}));
}

TEST_F(ChecksumsTest, Hash5TupleDirectionAgnostic)
{
    const auto client = IPAddress(IPv4Address("192.168.1.10"));
    const auto server = IPAddress(IPv4Address("10.0.0.5"));

    EXPECT_EQ(hash5Tuple(client, server, 12345, 443, 6, false), hash5Tuple(server, client, 443, 12345, 6, false));
}

TEST_F(ChecksumsTest, Hash5TupleDirectionUnique)
{
    const auto client = IPAddress(IPv4Address("192.168.1.10"));
    const auto server = IPAddress(IPv4Address("10.0.0.5"));

    EXPECT_NE(hash5Tuple(client, server, 12345, 443, 6, true), hash5Tuple(server, client, 443, 12345, 6, true));
}

TEST_F(ChecksumsTest, Hash5TupleStableAndSensitive)
{
    const auto client = IPAddress(IPv4Address("192.168.1.10"));
    const auto server = IPAddress(IPv4Address("10.0.0.5"));

    EXPECT_EQ(hash5Tuple(client, server, 12345, 443, 6, false), hash5Tuple(client, server, 12345, 443, 6, false));
    EXPECT_NE(hash5Tuple(client, server, 12345, 443, 6, false), hash5Tuple(client, server, 12345, 443, 17, false));
    EXPECT_NE(hash5Tuple(client, server, 12345, 443, 6, false), hash5Tuple(client, server, 12346, 443, 6, false));
}

TEST_F(ChecksumsTest, Hash5TupleSameAddressSortsPorts)
{
    const auto loop = IPAddress(IPv4Address("127.0.0.1"));

    EXPECT_EQ(hash5Tuple(loop, loop, 111, 222, 6, false), hash5Tuple(loop, loop, 222, 111, 6, false));
}

TEST_F(ChecksumsTest, Hash5TupleIpv6DistinctFromIpv4)
{
    const auto c4 = IPAddress(IPv4Address("192.168.1.10"));
    const auto s4 = IPAddress(IPv4Address("10.0.0.5"));
    const auto c6 = IPAddress(IPv6Address("2001:db8::1"));
    const auto s6 = IPAddress(IPv6Address("2001:db8::2"));

    EXPECT_NE(hash5Tuple(c4, s4, 12345, 443, 6, false), hash5Tuple(c6, s6, 12345, 443, 6, false));
    EXPECT_EQ(hash5Tuple(c6, s6, 12345, 443, 6, false), hash5Tuple(s6, c6, 443, 12345, 6, false));
}

} // namespace snet::layers
