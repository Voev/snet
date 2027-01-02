#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <vector>

#include <casket/utils/endianness.hpp>

#include <snet/layers/l3/ipv6_address.hpp>
#include <snet/layers/l3/ipv6_exts.hpp>

using namespace snet::layers;
using casket::host_to_be;

namespace
{

using OptionBuilder = IPv6TLVOptionHeader::IPv6TLVOptionBuilder;
using Option = IPv6TLVOptionHeader::IPv6Option;

} // namespace

TEST(Ipv6FragHeaderTest, FirstAndLastFragment)
{
    IPv6FragmentationHeader frag(0x12345678, 0, true);

    EXPECT_EQ(IPv6Extension::IPv6Fragmentation, frag.getExtensionType());
    EXPECT_EQ(8u, frag.getExtensionLen());
    EXPECT_EQ(host_to_be(0x12345678u), frag.getFragHeader()->id);
    EXPECT_EQ(0, frag.getFragHeader()->headerLen);

    EXPECT_TRUE(frag.isFirstFragment());
    EXPECT_TRUE(frag.isLastFragment());
    EXPECT_FALSE(frag.isMoreFragments());
    EXPECT_EQ(0, frag.getFragmentOffset());
}

TEST(Ipv6FragHeaderTest, NonZeroFragmentOffsetIsLost_BUG)
{
    // BUG (src/layers/l3/ipv6_exts.cpp IPv6FragmentationHeader ctor):
    // host_to_be(fragOffset << 3) promotes the argument to int, so a 32-bit
    // byte swap is done; the following & 0xf8ff then zeroes all offset bits.
    // Any non-zero fragment offset ends up written as 0 on the wire.
    IPv6FragmentationHeader frag(0xABCD0001, 16, false);

    EXPECT_TRUE(frag.isMoreFragments()); // the M flag survives the masking
    EXPECT_EQ(0, frag.getFragmentOffset()); // expected 16 - lost
    EXPECT_TRUE(frag.isFirstFragment()); // misleading consequence of the bug
    EXPECT_FALSE(frag.isLastFragment());
}

TEST(Ipv6HopByHopTest, BuildAndReadOptions)
{
    const uint8_t opt1Value[] = {0x01, 0x02};
    const uint8_t opt2Value[] = {0xFF};

    std::vector<OptionBuilder> builders;
    builders.emplace_back(5, opt1Value, 2);
    builders.emplace_back(4, opt2Value, 1);

    IPv6HopByHopHeader ext(builders);

    EXPECT_EQ(IPv6Extension::IPv6HopByHop, ext.getExtensionType());
    // 2 bytes base header + 4 + 3 bytes of options, padded to 16
    EXPECT_EQ(16u, ext.getExtensionLen());
}

TEST(Ipv6HopByHopTest, OptionCountAndLookup)
{
    const uint8_t value[] = {0xAA, 0xBB};

    std::vector<OptionBuilder> builders;
    builders.emplace_back(5, value, 2);
    builders.emplace_back(4, value, 2);

    IPv6HopByHopHeader ext(builders);

    // NOTE: the 6 trailing padding bytes are iterated as 6 Pad0 options
    // (IPv6Option::canAssign accepts any zero byte) - counting bug, see report
    EXPECT_EQ(8u, ext.getOptionCount());

    Option byType = ext.getOption(4);
    ASSERT_FALSE(byType.isNull());
    EXPECT_EQ(4, byType.getType());
    EXPECT_EQ(2u, byType.getDataSize());
    EXPECT_EQ(4u, byType.getTotalSize());

    EXPECT_TRUE(ext.getOption(9).isNull());
}

TEST(Ipv6HopByHopTest, OptionIteration)
{
    const uint8_t value[] = {0xAA};

    std::vector<OptionBuilder> builders;
    builders.emplace_back(5, value, 1);
    builders.emplace_back(4, value, 1);

    IPv6HopByHopHeader ext(builders);

    Option first = ext.getFirstOption();
    ASSERT_FALSE(first.isNull());
    EXPECT_EQ(5, first.getType());

    Option second = ext.getNextOption(first);
    ASSERT_FALSE(second.isNull());
    EXPECT_EQ(4, second.getType());

    Option third = ext.getNextOption(second);
    EXPECT_TRUE(third.isNull());
}

TEST(Ipv6HopByHopTest, Pad0OptionTakesSingleByte)
{
    const uint8_t value[] = {0xAA, 0xBB};

    std::vector<OptionBuilder> builders;
    builders.emplace_back(0, value, 2);
    builders.emplace_back(5, value, 2);

    IPv6HopByHopHeader ext(builders);

    // 2 real options + 1 padding byte read as Pad0
    EXPECT_EQ(3u, ext.getOptionCount());

    Option first = ext.getFirstOption();
    ASSERT_FALSE(first.isNull());
    // Pad0OptionType has no out-of-class definition, so it cannot be ODR-used
    EXPECT_EQ(0, first.getType()); // == Option::Pad0OptionType
    EXPECT_EQ(1u, first.getTotalSize());
    EXPECT_EQ(0u, first.getDataSize());

    Option second = ext.getNextOption(first);
    ASSERT_FALSE(second.isNull());
    EXPECT_EQ(5, second.getType());
}

TEST(Ipv6HopByHopTest, EmptyOptions)
{
    std::vector<OptionBuilder> builders;
    IPv6HopByHopHeader ext(builders);

    EXPECT_EQ(8u, ext.getExtensionLen());
    // All 6 option bytes are zero padding, yet each is reported as a Pad0
    // option instead of "no options" - counting bug, see report
    EXPECT_EQ(6u, ext.getOptionCount());
    EXPECT_FALSE(ext.getFirstOption().isNull());
}

TEST(Ipv6DestinationTest, OptionsReadable)
{
    const uint8_t value[] = {0x07};

    std::vector<OptionBuilder> builders;
    builders.emplace_back(2, value, 1);

    IPv6DestinationHeader ext(builders);

    EXPECT_EQ(IPv6Extension::IPv6Destination, ext.getExtensionType());
    // 1 real option + 3 padding bytes read as Pad0
    EXPECT_EQ(4u, ext.getOptionCount());

    Option opt = ext.getOption(2);
    ASSERT_FALSE(opt.isNull());
    EXPECT_EQ(1u, opt.getDataSize());
}

TEST(Ipv6RoutingTest, AdditionalDataAccess)
{
    uint8_t routingData[20];
    for (int i = 0; i < 20; i++)
        routingData[i] = static_cast<uint8_t>(i);

    IPv6RoutingHeader ext(2, 3, routingData, sizeof(routingData));

    EXPECT_EQ(IPv6Extension::IPv6Routing, ext.getExtensionType());
    // 4 bytes fixed + 20 bytes data = 24
    EXPECT_EQ(24u, ext.getExtensionLen());

    IPv6RoutingHeader::ipv6_routing_header* hdr = ext.getRoutingHeader();
    EXPECT_EQ(2, hdr->routingType);
    EXPECT_EQ(3, hdr->segmentsLeft);
    EXPECT_EQ(2, hdr->headerLen);

    ASSERT_NE(nullptr, ext.getRoutingAdditionalData());
    EXPECT_EQ(20u, ext.getRoutingAdditionalDataLength());
    EXPECT_EQ(0, memcmp(routingData, ext.getRoutingAdditionalData(), 20));
}

TEST(Ipv6RoutingTest, PaddingToMultipleOfEight)
{
    uint8_t routingData[10] = {};

    IPv6RoutingHeader ext(0, 0, routingData, sizeof(routingData));

    // 4 fixed + 10 data padded up to 16
    EXPECT_EQ(16u, ext.getExtensionLen());
    EXPECT_EQ(12u, ext.getRoutingAdditionalDataLength());
}

TEST(Ipv6RoutingTest, AsIPv6AddressIsNotImplemented)
{
    uint8_t addrBytes[16] = {};
    IPv6RoutingHeader ext(0, 0, addrBytes, sizeof(addrBytes));

    // Current implementation always returns the default (zero) address - the
    // real body is commented out in src/layers/l3/ipv6_exts.cpp
    EXPECT_TRUE(ext.getRoutingAdditionalDataAsIPv6Address() == IPv6Address());
}

TEST(Ipv6AuthHeaderTest, FieldsAndIcv)
{
    uint8_t icv[12];
    for (int i = 0; i < 12; i++)
        icv[i] = static_cast<uint8_t>(0x10 + i);

    IPv6AuthenticationHeader ext(0x11223344, 0x55667788, icv, sizeof(icv));

    EXPECT_EQ(IPv6Extension::IPv6AuthenticationHdr, ext.getExtensionType());
    // 12 bytes fixed + 12 bytes ICV
    EXPECT_EQ(24u, ext.getExtensionLen());

    IPv6AuthenticationHeader::ipv6_authentication_header* hdr = ext.getAuthHeader();
    EXPECT_EQ(host_to_be(0x11223344u), hdr->securityParametersIndex);
    EXPECT_EQ(host_to_be(0x55667788u), hdr->sequenceNumber);
    EXPECT_EQ(4, hdr->headerLen);

    ASSERT_NE(nullptr, ext.getIntegrityCheckValue());
    EXPECT_EQ(12u, ext.getIntegrityCheckValueLength());
    EXPECT_EQ(0, memcmp(icv, ext.getIntegrityCheckValue(), 12));
}

TEST(Ipv6AuthHeaderTest, IcvPadding)
{
    uint8_t icv[1] = {0x42};
    IPv6AuthenticationHeader ext(1, 1, icv, 1);

    // 12 fixed + 1 ICV byte padded up to 16
    EXPECT_EQ(16u, ext.getExtensionLen());
    EXPECT_EQ(4u, ext.getIntegrityCheckValueLength());
}
