#include <gtest/gtest.h>

#include <snet/tls/exts/session_ticket_ext.hpp>

#include <snet/utils/data_writer.hpp>
#include <snet/utils/decode_error.hpp>

#include <vector>

using namespace snet;
using namespace snet::tls;

TEST(SessionTicketExtTest, RoundTrip)
{
    SessionTicketExtension ext(std::vector<uint8_t>{0x01, 0x02, 0x03});

    std::vector<uint8_t> buf(3);
    EXPECT_EQ(3u, ext.serialize(Side::Client, nonstd::span<uint8_t>(buf.data(), buf.size())));

    SessionTicketExtension parsed;
    EXPECT_EQ(utils::DecodeError::None, parsed.deserialize(Side::Server, nonstd::span<const uint8_t>(buf.data(), buf.size())));
    ASSERT_EQ(3u, parsed.ticket().size());
    EXPECT_EQ(0x01, parsed.ticket()[0]);
}

TEST(SessionTicketExtTest, EmptyTicketIsValid)
{
    SessionTicketExtension ext;

    // presence without body is the "supports tickets" signal
    EXPECT_FALSE(ext.empty());
    EXPECT_EQ(0u, ext.serialize(Side::Client, nonstd::span<uint8_t>{}));

    SessionTicketExtension parsed;
    EXPECT_EQ(utils::DecodeError::None, parsed.deserialize(Side::Client, nonstd::span<const uint8_t>{}));
    EXPECT_EQ(0u, parsed.ticket().size());
}

TEST(SessionTicketExtTest, SerializeBufferTooSmall)
{
    SessionTicketExtension ext(std::vector<uint8_t>(10, 0xEE));

    std::vector<uint8_t> buf(9);
    EXPECT_EQ(kSerializationFailed, ext.serialize(Side::Server, nonstd::span<uint8_t>(buf.data(), buf.size())));
}

TEST(SessionTicketExtTest, DeserializeClearsOldTicket)
{
    SessionTicketExtension ext(std::vector<uint8_t>{0xAA, 0xBB});

    EXPECT_EQ(utils::DecodeError::None, ext.deserialize(Side::Client, nonstd::span<const uint8_t>{}));
    EXPECT_EQ(0u, ext.ticket().size());
}
