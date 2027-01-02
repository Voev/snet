#include <gtest/gtest.h>

#include <snet/tls/msgs/certificate_request.hpp>
#include <snet/utils/data_writer.hpp>
#include <snet/utils/decode_error.hpp>

#include <vector>

using namespace snet;
using namespace snet::tls;

namespace
{

MetaInfo meta(ProtocolVersion v)
{
    MetaInfo mi;
    mi.version = v;
    return mi;
}

std::vector<uint8_t> tls1Wire()
{
    // certTypes=[rsa_sign], certAuthorities=2 raw bytes
    return {0x01, 0x01, 0x00, 0x02, 'C', 'A'};
}

std::vector<uint8_t> tls12Wire()
{
    return {0x02, 0x01, 0x03, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04, 0x00, 0x02, 'C', 'A'};
}

std::vector<uint8_t> tls13Wire()
{
    // context="hi", extensions block = 2-byte zero length
    return {0x02, 'h', 'i', 0x00, 0x00};
}

} // namespace

TEST(TLSv1CertificateRequestTest, RoundTrip)
{
    const auto wire = tls1Wire();

    TLSv1CertificateRequest msg;
    ASSERT_FALSE(msg.deserialize(wire));

    ASSERT_EQ(1u, msg.certTypes.size());
    EXPECT_EQ(0x01, msg.certTypes[0]);
    ASSERT_EQ(2u, msg.certAuthorities.size());
    EXPECT_EQ('C', msg.certAuthorities[0]);

    std::vector<uint8_t> buf(wire.size());
    EXPECT_EQ(buf.size(), msg.serialize(nonstd::span<uint8_t>(buf.data(), buf.size())));
    EXPECT_EQ(wire, buf);
}

TEST(TLSv1CertificateRequestTest, RejectsMalformed)
{
    const std::vector<uint8_t> emptyTypes{0x00, 0x00, 0x00};
    const std::vector<uint8_t> caMismatch{0x01, 0x01, 0x00, 0x05, 'C'};
    const std::vector<uint8_t> truncated{0x01};

    TLSv1CertificateRequest msg;

    EXPECT_EQ(utils::DecodeError::LengthOutOfRange, msg.deserialize(emptyTypes));
    EXPECT_EQ(utils::DecodeError::LengthOutOfRange, msg.deserialize(caMismatch));
    EXPECT_EQ(utils::DecodeError::NotEnoughBytes, msg.deserialize(truncated));
}

TEST(TLSv1CertificateRequestTest, SerializeEmptyTypesOrSmallBufferFails)
{
    TLSv1CertificateRequest msg;

    std::vector<uint8_t> buf(16);
    EXPECT_EQ(kSerializationFailed, msg.serialize(nonstd::span<uint8_t>(buf.data(), buf.size())));

    const auto wire = tls1Wire();
    ASSERT_FALSE(msg.deserialize(wire));

    std::vector<uint8_t> small(wire.size() - 1);
    EXPECT_EQ(kSerializationFailed, msg.serialize(nonstd::span<uint8_t>(small.data(), small.size())));
}

TEST(TLSv12CertificateRequestTest, RoundTrip)
{
    const auto wire = tls12Wire();

    TLSv12CertificateRequest msg;
    ASSERT_FALSE(msg.deserialize(wire));

    ASSERT_EQ(2u, msg.certTypes.size());
    ASSERT_EQ(4u, msg.supportedSigAlgs.size());
    EXPECT_EQ(0x04, msg.supportedSigAlgs[0]);
    ASSERT_EQ(2u, msg.certAuthorities.size());

    std::vector<uint8_t> buf(wire.size());
    EXPECT_EQ(buf.size(), msg.serialize(nonstd::span<uint8_t>(buf.data(), buf.size())));
    EXPECT_EQ(wire, buf);
}

TEST(TLSv12CertificateRequestTest, RejectsMalformedSigAlgs)
{
    std::vector<uint8_t> odd{0x01, 0x01, 0x00, 0x03, 0x04, 0x03, 0x08, 0x00, 0x00};
    std::vector<uint8_t> empty{0x01, 0x01, 0x00, 0x00, 0x00, 0x00};

    TLSv12CertificateRequest msg;

    EXPECT_EQ(utils::DecodeError::SizeNotMultiple, msg.deserialize(odd));
    EXPECT_EQ(utils::DecodeError::SizeNotMultiple, msg.deserialize(empty));
}

TEST(TLSv12CertificateRequestTest, SerializeAllowsEmptyCertTypes_BUG)
{
    // deserialize requires 1..255 cert types, but serialize happily emits a
    // zero-length cert_types list: its own output is not re-parseable
    TLSv12CertificateRequest msg;

    std::vector<uint8_t> buf(8, 0);
    const auto written = msg.serialize(nonstd::span<uint8_t>(buf.data(), buf.size()));

    ASSERT_EQ(5u, written);
    TLSv12CertificateRequest back;
    EXPECT_TRUE(back.deserialize(nonstd::span<const uint8_t>(buf.data(), written)));
}

TEST(TLSv13CertificateRequestTest, RoundTrip)
{
    const auto wire = tls13Wire();

    TLSv13CertificateRequest msg;
    ASSERT_FALSE(msg.deserialize(wire));

    ASSERT_EQ(2u, msg.certRequestContext.size());
    EXPECT_EQ('h', msg.certRequestContext[0]);
    ASSERT_EQ(2u, msg.extensionsData.size());
    EXPECT_EQ(0, msg.extensionsData[0]);

    std::vector<uint8_t> buf(wire.size());
    EXPECT_EQ(buf.size(), msg.serialize(nonstd::span<uint8_t>(buf.data(), buf.size())));
    EXPECT_EQ(wire, buf);
}

TEST(TLSv13CertificateRequestTest, RejectsMalformed)
{
    const std::vector<uint8_t> extMismatch{0x00, 0x00, 0x07};
    const std::vector<uint8_t> noExtBytes{0x00}; // nothing left for the 2-byte ext length

    TLSv13CertificateRequest msg;

    EXPECT_EQ(utils::DecodeError::LengthOutOfRange, msg.deserialize(extMismatch));
    // remaining_bytes() - 2 underflows on size_t, so the mismatch is caught
    // only by accident: still reported as LengthOutOfRange
    EXPECT_EQ(utils::DecodeError::LengthOutOfRange, msg.deserialize(noExtBytes));
}

TEST(TLSv13CertificateRequestTest, SerializeRejectsShortExtensions)
{
    TLSv13CertificateRequest msg;
    msg.certRequestContext = nonstd::span<const uint8_t>();

    std::vector<uint8_t> buf(8, 0);
    EXPECT_EQ(kSerializationFailed, msg.serialize(nonstd::span<uint8_t>(buf.data(), buf.size())));

    const auto wire = tls13Wire();
    ASSERT_FALSE(msg.deserialize(wire));

    std::vector<uint8_t> small(wire.size() - 1);
    EXPECT_EQ(kSerializationFailed, msg.serialize(nonstd::span<uint8_t>(small.data(), small.size())));
}

TEST(CertificateRequestDispatchTest, SelectsVariantByVersion)
{
    const auto w1 = tls1Wire();
    const auto w12 = tls12Wire();
    const auto w13 = tls13Wire();

    CertificateRequest cr;

    ASSERT_FALSE(cr.deserialize(w1, meta(ProtocolVersion::TLSv1_0)));
    EXPECT_NE(nullptr, nonstd::get_if<TLSv1CertificateRequest>(&cr.message));

    ASSERT_FALSE(cr.deserialize(w12, meta(ProtocolVersion::TLSv1_2)));
    EXPECT_NE(nullptr, nonstd::get_if<TLSv12CertificateRequest>(&cr.message));

    ASSERT_FALSE(cr.deserialize(w13, meta(ProtocolVersion::TLSv1_3)));
    EXPECT_NE(nullptr, nonstd::get_if<TLSv13CertificateRequest>(&cr.message));

    std::vector<uint8_t> buf(w13.size());
    EXPECT_EQ(buf.size(), cr.serialize(nonstd::span<uint8_t>(buf.data(), buf.size())));
    EXPECT_EQ(w13, buf);
}

TEST(CertificateRequestDispatchTest, FailureLeavesVariantUntouched)
{
    const auto w12 = tls12Wire();

    CertificateRequest cr;
    ASSERT_FALSE(cr.deserialize(w12, meta(ProtocolVersion::TLSv1_2)));

    const std::vector<uint8_t> badTls13{0xFF};
    EXPECT_TRUE(cr.deserialize(badTls13, meta(ProtocolVersion::TLSv1_3)));

    // strong guarantee holds: the failed 1.3 parse did not replace the 1.2 message
    EXPECT_NE(nullptr, nonstd::get_if<TLSv12CertificateRequest>(&cr.message));
}
