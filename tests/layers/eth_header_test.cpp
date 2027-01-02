#include <gtest/gtest.h>

#include <sstream>

#include <snet/layers/in_memory_packet.hpp>
#include <snet/layers/l2/eth_header.hpp>

using namespace snet::layers;

namespace
{

// dst 01:02:03:04:05:06, src aa:bb:cc:dd:ee:ff, type IPv4
const uint8_t kEthIPv4[] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    0x08, 0x00
};

LayerInfo ethLayer(uint32_t offset = 0)
{
    return LayerInfo{Ethernet, offset, sizeof(ethernet_header), static_cast<uint16_t>(offset + sizeof(ethernet_header))};
}

InMemoryPacket makePacket(std::vector<uint8_t> data = std::vector<uint8_t>(kEthIPv4, kEthIPv4 + sizeof(kEthIPv4)))
{
    InMemoryPacket pkt(data.size());
    pkt.setData(data.data(), data.size());
    return pkt;
}

} // namespace

TEST(EthernetHeaderTest, InitializeRejectsWrongLayer)
{
    auto pkt = makePacket();
    const auto* packet = pkt.asPacket();

    EthernetHeader eth;
    EXPECT_FALSE(eth.initialize(LayerInfo{ARP, 0, 14, 14}, *packet));
    EXPECT_FALSE(eth.isValid());
    EXPECT_FALSE(static_cast<bool>(eth));

    // header does not fit into the packet
    EXPECT_FALSE(eth.initialize(ethLayer(3), *packet));
    EXPECT_FALSE(eth.isValid());

    ASSERT_TRUE(eth.initialize(ethLayer(), *packet));
    EXPECT_TRUE(eth.isValid());
}

TEST(EthernetHeaderTest, Fields)
{
    auto pkt = makePacket();
    const auto* packet = pkt.asPacket();

    EthernetHeader eth;
    ASSERT_TRUE(eth.initialize(ethLayer(), *packet));

    const std::vector<uint8_t> src{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    const std::vector<uint8_t> dst{0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    EXPECT_EQ(src, std::vector<uint8_t>(eth.srcMac().begin(), eth.srcMac().end()));
    EXPECT_EQ(dst, std::vector<uint8_t>(eth.dstMac().begin(), eth.dstMac().end()));
    EXPECT_EQ(EtherType::IP, eth.etherType());

    // raw access
    EXPECT_EQ(0x01, (*eth).dstMac[0]);
    EXPECT_EQ(0xAA, eth->srcMac[0]);
}

TEST(EthernetHeaderTest, NextProtocol)
{
    EthernetHeader invalid;
    EXPECT_EQ(UnknownProtocol, invalid.getNextProtocol());

    auto pkt = makePacket();
    EthernetHeader eth;
    ASSERT_TRUE(eth.initialize(ethLayer(), *pkt.asPacket()));
    EXPECT_EQ(IPv4, eth.getNextProtocol());

    const uint8_t arpType[] = {0x08, 0x06};
    std::vector<uint8_t> data(kEthIPv4, kEthIPv4 + sizeof(kEthIPv4));
    data[12] = arpType[0];
    data[13] = arpType[1];
    auto pktArp = makePacket(data);
    EthernetHeader ethArp;
    ASSERT_TRUE(ethArp.initialize(ethLayer(), *pktArp.asPacket()));
    EXPECT_EQ(ARP, ethArp.getNextProtocol());

    data[12] = 0x12;
    data[13] = 0x34; // unmapped ethertype
    auto pktUnknown = makePacket(data);
    EthernetHeader ethUnknown;
    ASSERT_TRUE(ethUnknown.initialize(ethLayer(), *pktUnknown.asPacket()));
    EXPECT_EQ(UnknownProtocol, ethUnknown.getNextProtocol());
}

TEST(EthernetHeaderTest, Print)
{
    std::ostringstream os;
    EthernetHeader invalid;
    invalid.print(os);
    EXPECT_EQ("Ethernet: [invalid]", os.str());

    auto pkt = makePacket();
    EthernetHeader eth;
    ASSERT_TRUE(eth.initialize(ethLayer(), *pkt.asPacket()));

    std::ostringstream os2;
    os2 << eth; // operator<<
    EXPECT_EQ("Ethernet: aa:bb:cc:dd:ee:ff -> 01:02:03:04:05:06  EtherType: 0x0800 (IPv4)", os2.str());
}

TEST(EthernetHeaderTest, PrintAllEtherTypes)
{
    auto printType = [](EtherType type)
    {
        std::vector<uint8_t> data(kEthIPv4, kEthIPv4 + sizeof(kEthIPv4));
        data[12] = static_cast<uint8_t>(static_cast<uint16_t>(type) >> 8);
        data[13] = static_cast<uint8_t>(static_cast<uint16_t>(type) & 0xFF);
        auto pkt = makePacket(data);
        EthernetHeader eth;
        EXPECT_TRUE(eth.initialize(ethLayer(), *pkt.asPacket()));
        std::ostringstream os;
        eth.print(os);
        return os.str();
    };

    EXPECT_NE(std::string::npos, printType(EtherType::ARP).find("(ARP)"));
    EXPECT_NE(std::string::npos, printType(EtherType::IPV6).find("(IPv6)"));
    EXPECT_NE(std::string::npos, printType(EtherType::VLAN).find("(VLAN (802.1Q))"));
    EXPECT_NE(std::string::npos, printType(EtherType::MPLS).find("(MPLS)"));
    EXPECT_NE(std::string::npos, printType(EtherType::PPP).find("(PPP)"));
    EXPECT_NE(std::string::npos, printType(EtherType::WAKE_ON_LAN).find("(Wake-on-LAN)"));
    EXPECT_NE(std::string::npos, printType(static_cast<EtherType>(0xFFFF)).find("(Unknown)"));
}
