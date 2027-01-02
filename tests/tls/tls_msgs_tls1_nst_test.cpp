#include <gtest/gtest.h>

#include <snet/tls/msgs/tls1_new_session_ticket.hpp>
#include <snet/utils/data_writer.hpp>
#include <snet/utils/decode_error.hpp>

#include <cstring>

#include <vector>

using namespace snet;
using namespace snet::tls;

namespace
{

std::vector<uint8_t> makeWire()
{
    const std::string ticket = "ticket";

    std::vector<uint8_t> wire{0x11, 0x22, 0x33, 0x44, 0x00, static_cast<uint8_t>(ticket.size())};
    wire.insert(wire.end(), ticket.begin(), ticket.end());
    return wire;
}

} // namespace

TEST(TLSv1NewSessionTicketTest, DeserializeValid)
{
    const auto wire = makeWire();

    TLSv1NewSessionTicket nst;
    ASSERT_EQ(utils::make_error_code(utils::DecodeError::None), nst.deserialize(nonstd::span<const uint8_t>(wire.data(), wire.size())));

    EXPECT_EQ(0x11223344u, nst.ticketLifetime);
    ASSERT_EQ(6u, nst.ticket.size());
    EXPECT_EQ(0, std::memcmp(nst.ticket.data(), "ticket", 6));
}

TEST(TLSv1NewSessionTicketTest, DeserializeEmptyTicket)
{
    const std::vector<uint8_t> wire{0x00, 0x00, 0x00, 30, 0x00, 0x00};

    TLSv1NewSessionTicket nst;
    ASSERT_EQ(utils::make_error_code(utils::DecodeError::None), nst.deserialize(nonstd::span<const uint8_t>(wire.data(), wire.size())));

    EXPECT_EQ(30u, nst.ticketLifetime);
    EXPECT_EQ(0u, nst.ticket.size());
}

TEST(TLSv1NewSessionTicketTest, RoundTrip)
{
    const std::vector<uint8_t> ticket{0xDE, 0xAD, 0xBE, 0xEF};

    TLSv1NewSessionTicket src;
    src.ticketLifetime = 7200;
    src.ticket = nonstd::span<const uint8_t>(ticket.data(), ticket.size());

    std::vector<uint8_t> buf(4 + 2 + ticket.size());
    ASSERT_EQ(buf.size(), src.serialize(nonstd::span<uint8_t>(buf.data(), buf.size())));

    const std::vector<uint8_t> expected{0x00, 0x00, 0x1C, 0x20, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF};
    EXPECT_EQ(expected, buf);

    TLSv1NewSessionTicket dst;
    ASSERT_EQ(utils::make_error_code(utils::DecodeError::None), dst.deserialize(nonstd::span<const uint8_t>(buf.data(), buf.size())));
    EXPECT_EQ(7200u, dst.ticketLifetime);
    ASSERT_EQ(4u, dst.ticket.size());
    EXPECT_EQ(0xDE, dst.ticket[0]);
    EXPECT_EQ(0xEF, dst.ticket[3]);
}

TEST(TLSv1NewSessionTicketTest, DeserializeMalformed)
{
    const std::vector<uint8_t> tooShort{0x00, 0x00, 0x00};
    const std::vector<uint8_t> trailing{0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xFF};
    const std::vector<uint8_t> lenBeyondEnd{0x00, 0x00, 0x00, 0x01, 0x00, 0x0A, 0x01, 0x02};

    TLSv1NewSessionTicket nst;
    nst.ticketLifetime = 99;

    // tooShort is misreported as TrailingBytes: get_uint32_t() checks room
    // with at_least_const(), which never records NotEnoughBytes
    EXPECT_EQ(utils::make_error_code(utils::DecodeError::TrailingBytes), nst.deserialize(tooShort));
    EXPECT_EQ(utils::make_error_code(utils::DecodeError::TrailingBytes), nst.deserialize(trailing));
    EXPECT_EQ(utils::make_error_code(utils::DecodeError::LengthOutOfRange), nst.deserialize(lenBeyondEnd));

    // strong-guarantee violation: a failure AFTER the lifetime read leaves the
    // parsed lifetime in place (lenBeyondEnd carried lifetime == 1)
    EXPECT_EQ(1u, nst.ticketLifetime);
    EXPECT_EQ(0u, nst.ticket.size());
}

TEST(TLSv1NewSessionTicketTest, SilentUint32UnderflowAcceptsTruncated_BUG)
{
    // 3-byte input: too short for the 4-byte lifetime, but get_uint32_t()
    // silently returns 0 without an error; the reader then re-parses from
    // offset 0 and the message is ACCEPTED as a valid empty-ticket NST
    const std::vector<uint8_t> crafted{0x00, 0x01, 0xAB};

    TLSv1NewSessionTicket nst;
    EXPECT_EQ(utils::make_error_code(utils::DecodeError::None), nst.deserialize(crafted));

    EXPECT_EQ(0u, nst.ticketLifetime);
    ASSERT_EQ(1u, nst.ticket.size());
    EXPECT_EQ(0xAB, nst.ticket[0]);
}

TEST(TLSv1NewSessionTicketTest, SerializeTooSmallReturnsSentinel)
{
    const std::vector<uint8_t> ticket{0x01, 0x02, 0x03};

    TLSv1NewSessionTicket nst;
    nst.ticketLifetime = 1;
    nst.ticket = nonstd::span<const uint8_t>(ticket.data(), ticket.size());

    std::vector<uint8_t> buf(6); // needs 9
    EXPECT_EQ(kSerializationFailed, nst.serialize(nonstd::span<uint8_t>(buf.data(), buf.size())));
}
