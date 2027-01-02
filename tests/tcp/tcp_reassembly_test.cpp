#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include <casket/utils/endianness.hpp>

#include <snet/layers/l2/mac_address.hpp>
#include <snet/layers/l4/tcp_reassembly.hpp>
#include <snet/layers/packet_builder.hpp>
#include <snet/layers/in_memory_packet.hpp>

using namespace snet::layers;

namespace
{

struct Message
{
    int8_t side;
    std::string data;
    size_t missingBytes;
};

std::vector<Message> g_messages;
int g_connStartCount = 0;
std::vector<TcpReassembly::ConnectionEndReason> g_connEndReasons;
ConnectionData g_lastConnData;
int g_cookie = 42;

void onMessageReady(int8_t side, const TcpStreamData& tcpData, void* userCookie)
{
    EXPECT_EQ(userCookie, &g_cookie);
    g_messages.push_back(
        {side, std::string(reinterpret_cast<const char*>(tcpData.getData()), tcpData.getDataLength()),
         tcpData.getMissingByteCount()});
}

void onConnectionStart(const ConnectionData& connectionData, void* userCookie)
{
    EXPECT_EQ(userCookie, &g_cookie);
    ++g_connStartCount;
    g_lastConnData = connectionData;
}

void onConnectionEnd(const ConnectionData& connectionData, TcpReassembly::ConnectionEndReason reason, void* userCookie)
{
    EXPECT_EQ(userCookie, &g_cookie);
    g_connEndReasons.push_back(reason);
    g_lastConnData = connectionData;
}

InMemoryPacket buildTcpPacket(const char* srcIp, const char* dstIp, uint16_t srcPort, uint16_t dstPort, uint32_t seq,
                              const std::string& payload, bool syn = false, bool fin = false, bool rst = false,
                              const timeval* timestamp = nullptr)
{
    InMemoryPacket pkt(2048);
    PacketBuilder<InMemoryPacket> builder(&pkt);

    auto dstMac = MacAddress::parse("00:11:22:33:44:55");
    auto srcMac = MacAddress::parse("AA:BB:CC:DD:EE:FF");

    builder.eth()
        .set(&ethernet_header::dstMac, dstMac.bytes)
        .set(&ethernet_header::srcMac, srcMac.bytes)
        .set(&ethernet_header::etherType, casket::host_to_be(static_cast<uint16_t>(EtherType::IP)))
        .build();

    auto srcAddr = IPv4Address(srcIp);
    auto dstAddr = IPv4Address(dstIp);

    builder.ipv4()
        .apply(setVerIhl, 4, 5)
        .set(&ipv4_header::ttl, 64)
        .set(&ipv4_header::protocol, IPProto::TCP)
        .apply(
            [&](ipv4_header* h)
            {
                std::memcpy(&h->saddr, srcAddr.asData(), 4);
                std::memcpy(&h->daddr, dstAddr.asData(), 4);
            })
        .build();

    builder.tcp()
        .set(&tcp_header::source, casket::host_to_be(srcPort))
        .set(&tcp_header::dest, casket::host_to_be(dstPort))
        .set(&tcp_header::seq, casket::host_to_be(seq))
        .set(&tcp_header::ack_seq, casket::host_to_be(1U))
        .set(&tcp_header::window, casket::host_to_be(static_cast<uint16_t>(65535)))
        .apply(
            [&](tcp_header* h)
            {
                TCPBits(h).doff(5).ack(true);
                if (syn)
                    TCPBits(h).syn(true);
                if (fin)
                    TCPBits(h).fin(true);
                if (rst)
                    TCPBits(h).rst(true);
            })
        .build();

    if (!payload.empty())
        builder.payload(payload);

    builder.build();

    if (timestamp != nullptr)
        pkt.asPacket()->setTimestamp(Timestamp(*timestamp));
    else
        pkt.asPacket()->setTimestamp(Timestamp::currentTime());

    return pkt;
}

constexpr const char* kClientIp = "192.168.1.10";
constexpr const char* kServerIp = "10.0.0.5";
constexpr uint16_t kClientPort = 12345;
constexpr uint16_t kServerPort = 443;

class TcpReassemblyTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        g_messages.clear();
        g_connStartCount = 0;
        g_connEndReasons.clear();
    }

    TcpReassembly makeReassembly(const TcpReassemblyConfiguration& config = TcpReassemblyConfiguration())
    {
        return TcpReassembly(onMessageReady, &g_cookie, onConnectionStart, onConnectionEnd, config);
    }
};

TEST_F(TcpReassemblyTest, NonIpPacket)
{
    InMemoryPacket pkt(2048);
    PacketBuilder<InMemoryPacket> builder(&pkt);

    auto dstMac = MacAddress::parse("00:11:22:33:44:55");
    auto srcMac = MacAddress::parse("AA:BB:CC:DD:EE:FF");

    builder.eth()
        .set(&ethernet_header::dstMac, dstMac.bytes)
        .set(&ethernet_header::srcMac, srcMac.bytes)
        .set(&ethernet_header::etherType, casket::host_to_be(static_cast<uint16_t>(EtherType::IP)))
        .build();
    builder.build();

    auto reassembly = makeReassembly();
    EXPECT_EQ(reassembly.reassemblePacket(pkt.asPacket()), TcpReassembly::NonIpPacket);
    EXPECT_EQ(g_connStartCount, 0);
}

TEST_F(TcpReassemblyTest, NonTcpPacket)
{
    InMemoryPacket pkt(2048);
    PacketBuilder<InMemoryPacket> builder(&pkt);

    auto dstMac = MacAddress::parse("00:11:22:33:44:55");
    auto srcMac = MacAddress::parse("AA:BB:CC:DD:EE:FF");

    builder.eth()
        .set(&ethernet_header::dstMac, dstMac.bytes)
        .set(&ethernet_header::srcMac, srcMac.bytes)
        .set(&ethernet_header::etherType, casket::host_to_be(static_cast<uint16_t>(EtherType::IP)))
        .build();

    builder.ipv4()
        .apply(setVerIhl, 4, 5)
        .set(&ipv4_header::ttl, 64)
        .set(&ipv4_header::protocol, IPProto::UDP)
        .set(&ipv4_header::saddr, IPv4Address(kClientIp))
        .set(&ipv4_header::daddr, IPv4Address(kServerIp))
        .build();

    builder.payload("hello");
    builder.build();

    auto reassembly = makeReassembly();
    EXPECT_EQ(reassembly.reassemblePacket(pkt.asPacket()), TcpReassembly::NonTcpPacket);
    EXPECT_EQ(g_connStartCount, 0);
}

TEST_F(TcpReassemblyTest, IgnoreBareAck)
{
    auto reassembly = makeReassembly();

    auto pkt = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "");
    EXPECT_EQ(reassembly.reassemblePacket(pkt.asPacket()), TcpReassembly::Ignore_PacketWithNoData);
    EXPECT_EQ(g_connStartCount, 0);
    EXPECT_TRUE(reassembly.getConnectionInformation().empty());
}

TEST_F(TcpReassemblyTest, BasicHandshakeDataFin)
{
    auto reassembly = makeReassembly();

    auto syn = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "", true);
    EXPECT_EQ(reassembly.reassemblePacket(syn.asPacket()), TcpReassembly::TcpMessageHandled);
    EXPECT_EQ(g_connStartCount, 1);
    EXPECT_EQ(g_messages.size(), 0U);

    auto synAck = buildTcpPacket(kServerIp, kClientIp, kServerPort, kClientPort, 5000, "", true);
    EXPECT_EQ(reassembly.reassemblePacket(synAck.asPacket()), TcpReassembly::TcpMessageHandled);

    auto ack = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1001, "");
    EXPECT_EQ(reassembly.reassemblePacket(ack.asPacket()), TcpReassembly::Ignore_PacketWithNoData);

    auto req = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1001, "GET /");
    EXPECT_EQ(reassembly.reassemblePacket(req.asPacket()), TcpReassembly::TcpMessageHandled);
    ASSERT_EQ(g_messages.size(), 1U);
    EXPECT_EQ(g_messages[0].side, 0);
    EXPECT_EQ(g_messages[0].data, "GET /");
    EXPECT_EQ(g_messages[0].missingBytes, 0U);

    EXPECT_GT(reassembly.isConnectionOpen(g_lastConnData), 0);

    auto resp = buildTcpPacket(kServerIp, kClientIp, kServerPort, kClientPort, 5001, "HTTP OK");
    EXPECT_EQ(reassembly.reassemblePacket(resp.asPacket()), TcpReassembly::TcpMessageHandled);
    ASSERT_EQ(g_messages.size(), 2U);
    EXPECT_EQ(g_messages[1].side, 1);
    EXPECT_EQ(g_messages[1].data, "HTTP OK");

    auto fin = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1006, "", false, true);
    EXPECT_EQ(reassembly.reassemblePacket(fin.asPacket()), TcpReassembly::FIN_RSTWithNoData);
    EXPECT_EQ(g_connEndReasons.size(), 0U);

    auto finAck = buildTcpPacket(kServerIp, kClientIp, kServerPort, kClientPort, 5008, "", false, true);
    EXPECT_EQ(reassembly.reassemblePacket(finAck.asPacket()), TcpReassembly::FIN_RSTWithNoData);
    ASSERT_EQ(g_connEndReasons.size(), 1U);
    EXPECT_EQ(g_connEndReasons[0], TcpReassembly::TcpReassemblyConnectionClosedByFIN_RST);
    EXPECT_EQ(reassembly.isConnectionOpen(g_lastConnData), 0);

    auto late = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1006, "late");
    EXPECT_EQ(reassembly.reassemblePacket(late.asPacket()), TcpReassembly::Ignore_PacketOfClosedFlow);
    EXPECT_EQ(g_messages.size(), 2U);
}

TEST_F(TcpReassemblyTest, RetransmissionIgnored)
{
    auto reassembly = makeReassembly();

    auto first = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "HELLO");
    EXPECT_EQ(reassembly.reassemblePacket(first.asPacket()), TcpReassembly::TcpMessageHandled);

    auto dup = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "HELLO");
    EXPECT_EQ(reassembly.reassemblePacket(dup.asPacket()), TcpReassembly::Ignore_Retransimission);
    EXPECT_EQ(g_messages.size(), 1U);
}

TEST_F(TcpReassemblyTest, PartialRetransmissionDeliversNewData)
{
    auto reassembly = makeReassembly();

    auto first = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "HELLO");
    EXPECT_EQ(reassembly.reassemblePacket(first.asPacket()), TcpReassembly::TcpMessageHandled);

    auto overlap = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1003, "LO WORLD");
    EXPECT_EQ(reassembly.reassemblePacket(overlap.asPacket()), TcpReassembly::TcpMessageHandled);

    ASSERT_EQ(g_messages.size(), 2U);
    EXPECT_EQ(g_messages[0].data, "HELLO");
    EXPECT_EQ(g_messages[1].data, " WORLD");
}

TEST_F(TcpReassemblyTest, OutOfOrderReordered)
{
    auto reassembly = makeReassembly();

    auto p1 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "AAAA");
    EXPECT_EQ(reassembly.reassemblePacket(p1.asPacket()), TcpReassembly::TcpMessageHandled);

    auto p3 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1008, "CCCC");
    EXPECT_EQ(reassembly.reassemblePacket(p3.asPacket()), TcpReassembly::OutOfOrderTcpMessageBuffered);
    EXPECT_EQ(g_messages.size(), 1U);

    auto p2 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1004, "BBBB");
    EXPECT_EQ(reassembly.reassemblePacket(p2.asPacket()), TcpReassembly::TcpMessageHandled);

    ASSERT_EQ(g_messages.size(), 3U);
    EXPECT_EQ(g_messages[1].data, "BBBB");
    EXPECT_EQ(g_messages[2].data, "CCCC");
}

TEST_F(TcpReassemblyTest, MissingDataFlushedByFin)
{
    auto reassembly = makeReassembly();

    auto p1 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "AAAA");
    EXPECT_EQ(reassembly.reassemblePacket(p1.asPacket()), TcpReassembly::TcpMessageHandled);

    auto p3 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1014, "CCCC");
    EXPECT_EQ(reassembly.reassemblePacket(p3.asPacket()), TcpReassembly::OutOfOrderTcpMessageBuffered);

    auto fin = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1004, "", false, true);
    EXPECT_EQ(reassembly.reassemblePacket(fin.asPacket()), TcpReassembly::FIN_RSTWithNoData);

    ASSERT_EQ(g_messages.size(), 2U);
    EXPECT_EQ(g_messages[1].data, "[10 bytes missing]CCCC");
    EXPECT_EQ(g_messages[1].missingBytes, 10U);
    EXPECT_TRUE(g_messages[1].side == 0);
}

TEST_F(TcpReassemblyTest, MissingDataFlushedBySideSwitch)
{
    auto reassembly = makeReassembly();

    auto p1 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "AAAA");
    EXPECT_EQ(reassembly.reassemblePacket(p1.asPacket()), TcpReassembly::TcpMessageHandled);

    auto frag = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1014, "CCCC");
    EXPECT_EQ(reassembly.reassemblePacket(frag.asPacket()), TcpReassembly::OutOfOrderTcpMessageBuffered);

    auto b1 = buildTcpPacket(kServerIp, kClientIp, kServerPort, kClientPort, 5000, "RE");
    EXPECT_EQ(reassembly.reassemblePacket(b1.asPacket()), TcpReassembly::TcpMessageHandled);

    auto a2 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1004, "BBBB");
    EXPECT_EQ(reassembly.reassemblePacket(a2.asPacket()), TcpReassembly::TcpMessageHandled);

    auto b2 = buildTcpPacket(kServerIp, kClientIp, kServerPort, kClientPort, 5002, "SP");
    EXPECT_EQ(reassembly.reassemblePacket(b2.asPacket()), TcpReassembly::TcpMessageHandled);

    ASSERT_EQ(g_messages.size(), 5U);
    EXPECT_EQ(g_messages[1].data, "RE");
    EXPECT_EQ(g_messages[2].data, "BBBB");
    EXPECT_EQ(g_messages[3].data, "[6 bytes missing]CCCC");
    EXPECT_EQ(g_messages[3].missingBytes, 6U);
    EXPECT_EQ(g_messages[4].data, "SP");

    auto late = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1008, "DDDD");
    EXPECT_EQ(reassembly.reassemblePacket(late.asPacket()), TcpReassembly::Ignore_Retransimission);
}

TEST_F(TcpReassemblyTest, BaseBufferClearConditionDisabled)
{
    TcpReassemblyConfiguration config(true, 5, 30, 0, false);
    auto reassembly = makeReassembly(config);

    auto p1 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "AAAA");
    EXPECT_EQ(reassembly.reassemblePacket(p1.asPacket()), TcpReassembly::TcpMessageHandled);

    auto frag = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1008, "CCCC");
    EXPECT_EQ(reassembly.reassemblePacket(frag.asPacket()), TcpReassembly::OutOfOrderTcpMessageBuffered);

    auto b1 = buildTcpPacket(kServerIp, kClientIp, kServerPort, kClientPort, 5000, "RE");
    EXPECT_EQ(reassembly.reassemblePacket(b1.asPacket()), TcpReassembly::TcpMessageHandled);

    auto b2 = buildTcpPacket(kServerIp, kClientIp, kServerPort, kClientPort, 5002, "SP");
    EXPECT_EQ(reassembly.reassemblePacket(b2.asPacket()), TcpReassembly::TcpMessageHandled);

    EXPECT_EQ(g_messages.size(), 3U);

    auto gap = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1004, "BBBB");
    EXPECT_EQ(reassembly.reassemblePacket(gap.asPacket()), TcpReassembly::TcpMessageHandled);

    ASSERT_EQ(g_messages.size(), 5U);
    EXPECT_EQ(g_messages[3].data, "BBBB");
    EXPECT_EQ(g_messages[4].data, "CCCC");
}

TEST_F(TcpReassemblyTest, RstClosesConnectionUnilaterally)
{
    auto reassembly = makeReassembly();

    auto data = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "AAAA");
    EXPECT_EQ(reassembly.reassemblePacket(data.asPacket()), TcpReassembly::TcpMessageHandled);

    auto rst = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1004, "", false, false, true);
    EXPECT_EQ(reassembly.reassemblePacket(rst.asPacket()), TcpReassembly::FIN_RSTWithNoData);

    ASSERT_EQ(g_connEndReasons.size(), 1U);
    EXPECT_EQ(g_connEndReasons[0], TcpReassembly::TcpReassemblyConnectionClosedByFIN_RST);
    EXPECT_EQ(reassembly.isConnectionOpen(g_lastConnData), 0);
}

TEST_F(TcpReassemblyTest, RstAfterFinClosesFlow)
{
    auto reassembly = makeReassembly();

    auto fin = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "", false, true);
    EXPECT_EQ(reassembly.reassemblePacket(fin.asPacket()), TcpReassembly::FIN_RSTWithNoData);
    EXPECT_EQ(g_connEndReasons.size(), 0U);

    auto rst = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1001, "", false, false, true);
    EXPECT_EQ(reassembly.reassemblePacket(rst.asPacket()), TcpReassembly::FIN_RSTWithNoData);

    ASSERT_EQ(g_connEndReasons.size(), 1U);
    EXPECT_EQ(reassembly.isConnectionOpen(g_lastConnData), 0);
}

TEST_F(TcpReassemblyTest, ManualCloseAndPurge)
{
    TcpReassemblyConfiguration config(true, 1, 30, 0, true);
    auto reassembly = makeReassembly(config);

    auto data = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "AAAA");
    EXPECT_EQ(reassembly.reassemblePacket(data.asPacket()), TcpReassembly::TcpMessageHandled);

    const uint32_t flowKey = g_lastConnData.flowKey;
    reassembly.closeConnection(flowKey);

    ASSERT_EQ(g_connEndReasons.size(), 1U);
    EXPECT_EQ(g_connEndReasons[0], TcpReassembly::TcpReassemblyConnectionClosedManually);
    EXPECT_EQ(reassembly.isConnectionOpen(g_lastConnData), 0);

    EXPECT_EQ(reassembly.purgeClosedConnections(), 0U);

    std::this_thread::sleep_for(std::chrono::milliseconds(1200));

    EXPECT_EQ(reassembly.purgeClosedConnections(), 1U);
    EXPECT_TRUE(reassembly.getConnectionInformation().empty());
    EXPECT_LT(reassembly.isConnectionOpen(g_lastConnData), 0);

    reassembly.closeConnection(flowKey);
    EXPECT_EQ(g_connEndReasons.size(), 1U);
}

TEST_F(TcpReassemblyTest, CloseAllConnections)
{
    auto reassembly = makeReassembly();

    auto a1 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "A");
    EXPECT_EQ(reassembly.reassemblePacket(a1.asPacket()), TcpReassembly::TcpMessageHandled);

    auto a2 = buildTcpPacket("192.168.1.11", kServerIp, 23456, kServerPort, 1000, "B");
    EXPECT_EQ(reassembly.reassemblePacket(a2.asPacket()), TcpReassembly::TcpMessageHandled);
    EXPECT_EQ(g_connStartCount, 2);

    reassembly.closeAllConnections();
    EXPECT_EQ(g_connEndReasons.size(), 2U);

    reassembly.closeAllConnections();
    EXPECT_EQ(g_connEndReasons.size(), 2U);
}

TEST_F(TcpReassemblyTest, MaxOutOfOrderFragmentsTriggersMissingFlush)
{
    TcpReassemblyConfiguration config(true, 5, 30, 2, true);
    auto reassembly = makeReassembly(config);

    auto p1 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "AAAA");
    EXPECT_EQ(reassembly.reassemblePacket(p1.asPacket()), TcpReassembly::TcpMessageHandled);

    auto f1 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1014, "BBBB");
    EXPECT_EQ(reassembly.reassemblePacket(f1.asPacket()), TcpReassembly::OutOfOrderTcpMessageBuffered);

    auto f2 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1018, "CCCC");
    EXPECT_EQ(reassembly.reassemblePacket(f2.asPacket()), TcpReassembly::OutOfOrderTcpMessageBuffered);

    auto f3 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1022, "DDDD");
    EXPECT_EQ(reassembly.reassemblePacket(f3.asPacket()), TcpReassembly::OutOfOrderTcpMessageBuffered);

    ASSERT_EQ(g_messages.size(), 4U);
    EXPECT_EQ(g_messages[1].data, "[10 bytes missing]BBBB");
    EXPECT_EQ(g_messages[1].missingBytes, 10U);
    EXPECT_EQ(g_messages[2].data, "CCCC");
    EXPECT_EQ(g_messages[3].data, "DDDD");
}

TEST_F(TcpReassemblyTest, KeepConnectionInfoWhenRemoveDisabled)
{
    TcpReassemblyConfiguration config(false, 5, 30, 0, true);
    auto reassembly = makeReassembly(config);

    auto data = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "AAAA");
    EXPECT_EQ(reassembly.reassemblePacket(data.asPacket()), TcpReassembly::TcpMessageHandled);

    auto fin = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1004, "", false, true);
    EXPECT_EQ(reassembly.reassemblePacket(fin.asPacket()), TcpReassembly::FIN_RSTWithNoData);

    auto finAck = buildTcpPacket(kServerIp, kClientIp, kServerPort, kClientPort, 5000, "", false, true);
    EXPECT_EQ(reassembly.reassemblePacket(finAck.asPacket()), TcpReassembly::FIN_RSTWithNoData);

    EXPECT_EQ(g_connEndReasons.size(), 1U);
    EXPECT_EQ(reassembly.getConnectionInformation().size(), 1U);
    EXPECT_EQ(reassembly.isConnectionOpen(g_lastConnData), 0);
}

TEST_F(TcpReassemblyTest, ConnectionStartEndTime)
{
    auto reassembly = makeReassembly();

    timeval ts1;
    ts1.tv_sec = 1000;
    ts1.tv_usec = 500000;
    timeval ts2;
    ts2.tv_sec = 2000;
    ts2.tv_usec = 250000;

    auto p1 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "AAAA", false, false, false, &ts1);
    EXPECT_EQ(reassembly.reassemblePacket(p1.asPacket()), TcpReassembly::TcpMessageHandled);

    auto p2 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1004, "BBBB", false, false, false, &ts2);
    EXPECT_EQ(reassembly.reassemblePacket(p2.asPacket()), TcpReassembly::TcpMessageHandled);

    ASSERT_EQ(reassembly.getConnectionInformation().size(), 1U);
    const auto& conn = reassembly.getConnectionInformation().begin()->second;
    EXPECT_EQ(conn.startTime.tv_sec, 1000);
    EXPECT_EQ(conn.startTime.tv_usec, 500000);
    EXPECT_EQ(conn.endTime.tv_sec, 2000);
    EXPECT_EQ(conn.endTime.tv_usec, 250000);
    EXPECT_EQ(conn.srcPort, kClientPort);
    EXPECT_EQ(conn.dstPort, kServerPort);
    EXPECT_EQ(conn.srcIP.toString(), std::string(kClientIp));
    EXPECT_EQ(conn.dstIP.toString(), std::string(kServerIp));
}

TEST_F(TcpReassemblyTest, SequenceNumberWrapAround)
{
    auto reassembly = makeReassembly();

    auto p1 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 0xFFFFFFFEU, "AB");
    EXPECT_EQ(reassembly.reassemblePacket(p1.asPacket()), TcpReassembly::TcpMessageHandled);

    auto p2 = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 0, "CD");
    EXPECT_EQ(reassembly.reassemblePacket(p2.asPacket()), TcpReassembly::TcpMessageHandled);

    ASSERT_EQ(g_messages.size(), 2U);
    EXPECT_EQ(g_messages[0].data, "AB");
    EXPECT_EQ(g_messages[1].data, "CD");
}

TEST_F(TcpReassemblyTest, ConnectionInfoListPopulated)
{
    auto reassembly = makeReassembly();

    auto data = buildTcpPacket(kClientIp, kServerIp, kClientPort, kServerPort, 1000, "AAAA");
    EXPECT_EQ(reassembly.reassemblePacket(data.asPacket()), TcpReassembly::TcpMessageHandled);

    EXPECT_EQ(reassembly.getConnectionInformation().size(), 1U);
    EXPECT_GT(g_lastConnData.flowKey, 0U);
}

} // namespace
