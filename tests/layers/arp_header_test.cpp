#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <sstream>

#include <snet/layers/in_memory_packet.hpp>
#include <snet/layers/l2/arp_header.hpp>

using namespace snet::layers;

namespace
{

// eth(14) + arp(28) request from 01:02:03:04:05:06 / 192.168.0.1 to 00:00:00:00:00:00 / 192.168.0.2
const uint8_t kArpRequest[] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x08, 0x06,
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    0xC0, 0xA8, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xC0, 0xA8, 0x00, 0x02
};

LayerInfo arpLayer(uint16_t headerLength = sizeof(arp_header))
{
    return LayerInfo{ARP, 14, headerLength, (uint16_t)(14 + headerLength)};
}

InMemoryPacket makePacket(std::vector<uint8_t> data = std::vector<uint8_t>(kArpRequest, kArpRequest + sizeof(kArpRequest)))
{
    InMemoryPacket pkt(data.size());
    pkt.setData(data.data(), data.size());
    return pkt;
}

} // namespace

TEST(ArpHeaderTest, InitializeAndAccessors)
{
    auto pkt = makePacket();
    ArpHeader arp;

    ASSERT_TRUE(arp.initialize(arpLayer(), *pkt.asPacket()));
    ASSERT_TRUE(arp.isValid());
    ASSERT_TRUE(static_cast<bool>(arp));
    EXPECT_EQ(UnknownProtocol, arp.getNextProtocol());

    EXPECT_EQ(0x0100, arp->htype); // raw struct read is native LE of the BE wire bytes
    EXPECT_EQ(1u, arp.hardwareType());
    EXPECT_EQ(0x0800u, arp.protocolType());
    EXPECT_EQ(6u, arp.hardwareLen());
    EXPECT_EQ(4u, arp.protocolLen());
    EXPECT_EQ(ArpOp::Request, arp.operation());

    ASSERT_EQ(6u, arp.senderHwAddr().size());
    EXPECT_EQ(0x01, arp.senderHwAddr()[0]);
    EXPECT_EQ(0x06, arp.senderHwAddr()[5]);
    // spa/tpa are returned raw in network order: 192.168.0.1 / .2
    EXPECT_EQ(0xC0A80001u, ntohl(arp.senderProtoAddr()));
    EXPECT_EQ(0xC0A80002u, ntohl(arp.targetProtoAddr()));
    EXPECT_EQ(6u, arp.targetHwAddr().size());
}

TEST(ArpHeaderTest, InitializeRejectsShortLayer)
{
    auto pkt = makePacket();
    LayerInfo shortLayer = arpLayer(sizeof(arp_header) - 1);
    ArpHeader arp;

    EXPECT_FALSE(arp.initialize(shortLayer, *pkt.asPacket()));
    EXPECT_FALSE(arp.isValid());
}

TEST(ArpHeaderTest, InitializeRejectsTruncatedPacket)
{
    std::vector<uint8_t> truncated(kArpRequest, kArpRequest + 14 + sizeof(arp_header) - 1);
    auto pkt = makePacket(truncated);
    ArpHeader arp;

    EXPECT_FALSE(arp.initialize(arpLayer(), *pkt.asPacket()));
    EXPECT_FALSE(arp.isValid());
}

TEST(ArpHeaderTest, PrintRequest)
{
    auto pkt = makePacket();
    ArpHeader arp;
    ASSERT_TRUE(arp.initialize(arpLayer(), *pkt.asPacket()));

    std::ostringstream os;
    os << arp;

    const std::string out = os.str();
    EXPECT_NE(std::string::npos, out.find("ARP Request"));
    EXPECT_NE(std::string::npos, out.find("htype=1"));
    EXPECT_NE(std::string::npos, out.find("ptype=0x800"));
    EXPECT_NE(std::string::npos, out.find("sha=01:02:03:04:05:06"));
    EXPECT_NE(std::string::npos, out.find("spa=192.168.0.1"));
    EXPECT_NE(std::string::npos, out.find("tpa=192.168.0.2"));
}

TEST(ArpHeaderTest, PrintInvalid)
{
    ArpHeader arp;
    std::ostringstream os;

    os << arp;

    EXPECT_EQ("ARP: <invalid>", os.str());
}

TEST(ArpHeaderTest, ReplyAndUnknownOps)
{
    auto data = std::vector<uint8_t>(kArpRequest, kArpRequest + sizeof(kArpRequest));
    data[14 + 6] = 0x00; data[14 + 7] = 0x02; // op = Reply
    auto pkt = makePacket(data);
    ArpHeader arp;
    ASSERT_TRUE(arp.initialize(arpLayer(), *pkt.asPacket()));

    std::ostringstream os;
    os << arp;
    EXPECT_NE(std::string::npos, os.str().find("ARP Reply"));
}

TEST(ArpHeaderTest, DrarpOpsPrintedAsUnknown_BUG)
{
    // opToString has no cases for DrarpRequest(5)/DrarpReply(6)/DrarpError(7)
    auto data = std::vector<uint8_t>(kArpRequest, kArpRequest + sizeof(kArpRequest));
    data[14 + 6] = 0x00; data[14 + 7] = 0x05; // op = DrarpRequest
    auto pkt = makePacket(data);
    ArpHeader arp;
    ASSERT_TRUE(arp.initialize(arpLayer(), *pkt.asPacket()));

    EXPECT_EQ(static_cast<ArpOp>(5), arp.operation());

    std::ostringstream os;
    os << arp;
    EXPECT_NE(std::string::npos, os.str().find("Unknown"));
}

TEST(ArpHeaderTest, HardwareLenIsAttackerControlled_BUG)
{
    // senderHwAddr()/targetHwAddr() size the span by the in-packet hlen
    // instead of the fixed 6 bytes present in the struct: a hostile hlen
    // yields an out-of-bounds span (read past sha/tha)
    auto data = std::vector<uint8_t>(kArpRequest, kArpRequest + sizeof(kArpRequest));
    data[14 + 4] = 17; // hlen = 17
    auto pkt = makePacket(data);
    ArpHeader arp;
    ASSERT_TRUE(arp.initialize(arpLayer(), *pkt.asPacket()));

    EXPECT_EQ(17u, arp.senderHwAddr().size());
    EXPECT_EQ(17u, arp.targetHwAddr().size());
}
