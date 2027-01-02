#include <gtest/gtest.h>

#include <snet/tls/msgs/key_update.hpp>
#include <snet/utils/decode_error.hpp>

#include <casket/utils/exception.hpp>

using namespace snet::tls;
using snet::utils::DecodeError;
using snet::utils::make_error_code;

TEST(KeyUpdateTest, DefaultIsNotRequested)
{
    KeyUpdate ku;
    EXPECT_EQ(KeyUpdate::RequestUpdate::UpdateNotRequested, ku.requestUpdate);
}

TEST(KeyUpdateTest, RoundTripBothValues)
{
    for (const auto ru : {KeyUpdate::RequestUpdate::UpdateNotRequested, KeyUpdate::RequestUpdate::UpdateRequested})
    {
        KeyUpdate src(ru);

        uint8_t buf[1] = {0xFF};
        ASSERT_EQ(1u, src.serialize(nonstd::span<uint8_t>(buf, 1)));

        KeyUpdate dst;
        EXPECT_EQ(std::error_code{}, dst.deserialize(nonstd::span<const uint8_t>(buf, 1)));
        EXPECT_EQ(ru, dst.requestUpdate);
    }
}

TEST(KeyUpdateTest, DeserializeMalformed)
{
    const uint8_t empty = 0;
    const uint8_t twoBytes[2] = {1, 0};
    const uint8_t badValue = 2;

    KeyUpdate ku(KeyUpdate::RequestUpdate::UpdateRequested);

    EXPECT_EQ(make_error_code(DecodeError::NotEnoughBytes), ku.deserialize(nonstd::span<const uint8_t>()));
    EXPECT_EQ(make_error_code(DecodeError::NotEnoughBytes), ku.deserialize(nonstd::span<const uint8_t>(&empty, 0)));
    EXPECT_EQ(make_error_code(DecodeError::NotEnoughBytes), ku.deserialize(nonstd::span<const uint8_t>(twoBytes, 2)));
    EXPECT_EQ(make_error_code(DecodeError::MalformedMessage), ku.deserialize(nonstd::span<const uint8_t>(&badValue, 1)));

    // failed parse must not touch the previous value
    EXPECT_EQ(KeyUpdate::RequestUpdate::UpdateRequested, ku.requestUpdate);
}

TEST(KeyUpdateTest, SerializeThrowsOnEmptyOutput)
{
    KeyUpdate ku(KeyUpdate::RequestUpdate::UpdateRequested);

    EXPECT_THROW(ku.serialize(nonstd::span<uint8_t>()), casket::RuntimeError);

    uint8_t buf[1] = {0};
    EXPECT_EQ(1u, ku.serialize(nonstd::span<uint8_t>(buf, 1)));
    EXPECT_EQ(1, buf[0]);
}
