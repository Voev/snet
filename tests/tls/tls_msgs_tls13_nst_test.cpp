#include <gtest/gtest.h>

#include <snet/tls/msgs/tls13_new_session_ticket.hpp>

#include <snet/utils/data_writer.hpp>
#include <snet/utils/decode_error.hpp>

#include <vector>

using namespace snet;
using namespace snet::tls;

namespace
{

std::vector<uint8_t> makeNst(bool withExts = true)
{
    std::vector<uint8_t> in{
        0x00, 0x00, 0x1C, 0x20, // lifetime 7200
        0x11, 0x22, 0x33, 0x44, // age add
        0x01, 0xAB,             // nonce len 1
        0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF // ticket len 2 + value
    };
    if (withExts)
    {
        in.insert(in.end(), {0x00, 0x00}); // exts total 0
    }
    return in;
}

} // namespace

TEST(TLSv13NSTTest, RoundTrip)
{
    const auto in = makeNst();

    TLSv13NewSessionTicket nst;
    const auto ec = nst.deserialize(nonstd::span<const uint8_t>(in.data(), in.size()));
    ASSERT_FALSE(ec);

    EXPECT_EQ(7200u, nst.ticketLifetime);
    EXPECT_EQ(0x11223344u, nst.ticketAgeAdd);
    ASSERT_EQ(1u, nst.ticketNonce.size());
    EXPECT_EQ(0xAB, nst.ticketNonce[0]);
    ASSERT_EQ(4u, nst.ticket.size());
    EXPECT_EQ(0xDE, nst.ticket[0]);
    EXPECT_EQ(2u, nst.extsData.size());

    std::vector<uint8_t> out(in.size());
    const auto written = nst.serialize(nonstd::span<uint8_t>(out.data(), out.size()));
    ASSERT_EQ(in.size(), written);
    EXPECT_EQ(in, out);
}

TEST(TLSv13NSTTest, EmptyTicketRejected)
{
    std::vector<uint8_t> in{
        0x00, 0x00, 0x00, 0x0A,
        0x00, 0x00, 0x00, 0x0B,
        0x00,       // nonce empty
        0x00, 0x00, // ticket empty
        0x00, 0x00
    };

    TLSv13NewSessionTicket nst;
    const auto ec = nst.deserialize(nonstd::span<const uint8_t>(in.data(), in.size()));
    EXPECT_EQ(utils::DecodeError::LengthOutOfRange, static_cast<utils::DecodeError>(ec.value()));
}

TEST(TLSv13NSTTest, ExtsTotalMismatch)
{
    auto in = makeNst();
    in.push_back(0xFF); // trailing byte: extTotal (0) no longer matches

    TLSv13NewSessionTicket nst;
    const auto ec = nst.deserialize(nonstd::span<const uint8_t>(in.data(), in.size()));
    EXPECT_EQ(utils::DecodeError::LengthOutOfRange, static_cast<utils::DecodeError>(ec.value()));
}

TEST(TLSv13NSTTest, TruncatedInput)
{
    // only lifetime present: ageAdd read is silently 0 (get_uint32_t bug),
    // failure surfaces later at the nonce length field
    const std::vector<uint8_t> in{0x00, 0x00, 0x00, 0x0A};

    TLSv13NewSessionTicket nst;
    const auto ec = nst.deserialize(nonstd::span<const uint8_t>(in.data(), in.size()));
    EXPECT_TRUE(bool(ec));
    EXPECT_EQ(utils::DecodeError::NotEnoughBytes, static_cast<utils::DecodeError>(ec.value()));
}

TEST(TLSv13NSTTest, DeserializeClearsPreviousState)
{
    TLSv13NewSessionTicket nst;
    const auto in = makeNst();
    ASSERT_FALSE(nst.deserialize(nonstd::span<const uint8_t>(in.data(), in.size())));

    const std::vector<uint8_t> bad{0x01};
    EXPECT_TRUE(bool(nst.deserialize(nonstd::span<const uint8_t>(bad.data(), bad.size()))));

    // state was reset at entry, so the failed parse leaves an empty ticket
    EXPECT_TRUE(nst.ticket.empty());
    EXPECT_EQ(0u, nst.ticketLifetime);
}

TEST(TLSv13NSTTest, SerializeFailures)
{
    const std::vector<uint8_t> ticketBytes{0xAA};
    const std::vector<uint8_t> extsBytes{0x00, 0x00};

    TLSv13NewSessionTicket nst;
    nst.ticketLifetime = 1;
    nst.ticket = nonstd::span<const uint8_t>(ticketBytes.data(), ticketBytes.size());

    // extsData must carry at least the 2-byte extensions total
    EXPECT_EQ(kSerializationFailed, nst.serialize(nonstd::span<uint8_t>{}));

    nst.extsData = nonstd::span<const uint8_t>(extsBytes.data(), extsBytes.size());

    std::vector<uint8_t> tiny(10); // need 4+4+1+0+2+1+2 = 14
    EXPECT_EQ(kSerializationFailed, nst.serialize(nonstd::span<uint8_t>(tiny.data(), tiny.size())));

    std::vector<uint8_t> ok(14);
    EXPECT_EQ(14u, nst.serialize(nonstd::span<uint8_t>(ok.data(), ok.size())));
}
