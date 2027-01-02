#include <gtest/gtest.h>

#include <sstream>

#include <snet/layers/in_memory_packet.hpp>
#include <snet/layers/l4/tcp_header.hpp>

using namespace snet::layers;

namespace
{

// 1234 -> 80, seq=0x11223344, ack=0x55667788, doff=5, SYN|ACK, win=0xF0F0, csum=0x1234, urg=0
const uint8_t kTcpSyn[] = {0x04, 0xD2, 0x00, 0x50, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                           0x77, 0x88, 0x50, 0x12, 0xF0, 0xF0, 0x12, 0x34, 0x00, 0x00};

LayerInfo tcpLayer(uint32_t offset = 0)
{
    return LayerInfo{TCP, offset, sizeof(tcp_header), static_cast<uint16_t>(offset + sizeof(tcp_header))};
}

InMemoryPacket makePacket(std::vector<uint8_t> data = std::vector<uint8_t>(kTcpSyn, kTcpSyn + sizeof(kTcpSyn)))
{
    InMemoryPacket pkt(data.size());
    pkt.setData(data.data(), data.size());
    return pkt;
}

} // namespace

TEST(TCPHeaderTest, InitializeRejectsWrongLayer)
{
    auto pkt = makePacket();
    const auto* packet = pkt.asPacket();

    TCPHeader tcp;
    EXPECT_FALSE(tcp.initialize(LayerInfo{UDP, 0, 20, 20}, *packet));
    EXPECT_FALSE(tcp.initialize(tcpLayer(2), *packet)); // truncated
    EXPECT_FALSE(tcp.isValid());

    ASSERT_TRUE(tcp.initialize(tcpLayer(), *packet));
    EXPECT_TRUE(tcp.isValid());
}

TEST(TCPHeaderTest, Fields)
{
    auto pkt = makePacket();
    TCPHeader tcp;
    ASSERT_TRUE(tcp.initialize(tcpLayer(), *pkt.asPacket()));

    EXPECT_EQ(1234, tcp.srcPort());
    EXPECT_EQ(80, tcp.dstPort());
    EXPECT_EQ(0x11223344u, tcp.seqNum());
    EXPECT_EQ(0x55667788u, tcp.ackNum());
    EXPECT_EQ(5, tcp.headerLen());
    EXPECT_EQ(20, tcp.headerLength());
    EXPECT_EQ(0xF0F0, tcp.window());
    EXPECT_EQ(0x1234, tcp.checksum());
    EXPECT_EQ(0, tcp.urgentPtr());

    EXPECT_TRUE(tcp.isSYN());
    EXPECT_TRUE(tcp.isACK());
    EXPECT_FALSE(tcp.isFIN());
    EXPECT_FALSE(tcp.isRST());
    EXPECT_FALSE(tcp.isPSH());
    EXPECT_FALSE(tcp.isURG());

    EXPECT_EQ(0u, tcp.optionsLength());
    EXPECT_EQ(nullptr, tcp.options());
}

TEST(TCPHeaderTest, Options)
{
    std::vector<uint8_t> data(kTcpSyn, kTcpSyn + sizeof(kTcpSyn));
    data[12] = 0x60;                                   // doff = 6
    data.insert(data.end(), {0x02, 0x04, 0x05, 0xB4}); // MSS option

    auto pkt = makePacket(data);
    TCPHeader tcp;
    ASSERT_TRUE(tcp.initialize(tcpLayer(), *pkt.asPacket()));

    EXPECT_EQ(6, tcp.headerLen());
    EXPECT_EQ(24, tcp.headerLength());
    EXPECT_EQ(4u, tcp.optionsLength());
    ASSERT_NE(nullptr, tcp.options());
    EXPECT_EQ(0x02, tcp.options()[0]);
}

TEST(TCPHeaderTest, AllFlags)
{
    std::vector<uint8_t> data(kTcpSyn, kTcpSyn + sizeof(kTcpSyn));
    data[13] = 0x3F; // FIN SYN RST PSH ACK URG

    auto pkt = makePacket(data);
    TCPHeader tcp;
    ASSERT_TRUE(tcp.initialize(tcpLayer(), *pkt.asPacket()));

    EXPECT_TRUE(tcp.isFIN());
    EXPECT_TRUE(tcp.isSYN());
    EXPECT_TRUE(tcp.isRST());
    EXPECT_TRUE(tcp.isPSH());
    EXPECT_TRUE(tcp.isACK());
    EXPECT_TRUE(tcp.isURG());
}

TEST(TCPHeaderTest, Print)
{
    std::ostringstream os;
    TCPHeader invalid;
    invalid.print(os);
    EXPECT_EQ("TCP: [invalid]", os.str());

    auto pkt = makePacket();
    TCPHeader tcp;
    ASSERT_TRUE(tcp.initialize(tcpLayer(), *pkt.asPacket()));

    std::ostringstream os2;
    tcp.print(os2);
    EXPECT_EQ("TCP: 1234 -> 80 (seq=287454020, ack=1432778632, flags=SYN ACK )", os2.str());

    std::vector<uint8_t> data(kTcpSyn, kTcpSyn + sizeof(kTcpSyn));
    data[12] = 0x60;
    data.insert(data.end(), {0x02, 0x04, 0x05, 0xB4});
    auto pktOpt = makePacket(data);
    TCPHeader tcpOpt;
    ASSERT_TRUE(tcpOpt.initialize(tcpLayer(), *pktOpt.asPacket()));
    std::ostringstream os3;
    tcpOpt.print(os3);
    EXPECT_NE(std::string::npos, os3.str().find("[options=4 bytes]"));
}

TEST(TCPHeaderTest, FromRaw)
{
    auto pkt = makePacket();
    TCPHeader tcp;
    ASSERT_TRUE(tcp.initialize(tcpLayer(), *pkt.asPacket()));

    const auto copy = TCPHeader::fromRaw(tcp.raw());
    EXPECT_EQ(1234, copy.srcPort());
    EXPECT_TRUE(copy.isValid());
}
