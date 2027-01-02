#include <gtest/gtest.h>

#include <snet/crypto/signature_scheme.hpp>
#include <snet/tls/exts/cert_signature_algorithms.hpp>

#include <cstring>

using namespace snet;
using namespace snet::tls;
using snet::crypto::SignatureScheme;

namespace
{

std::vector<uint8_t> wireOf(const CertSignatureAlgorithms& ext)
{
    std::vector<uint8_t> buf(2 + ext.supportedSchemes().size() * 2);
    const auto written = ext.serialize(Side::Client, nonstd::span<uint8_t>(buf.data(), buf.size()));
    EXPECT_EQ(buf.size(), written);
    buf.resize(written == kSerializationFailed ? 0 : written);
    return buf;
}

} // namespace

TEST(CertSignatureAlgorithmsTest, SerializeWireFormat)
{
    CertSignatureAlgorithms ext({SignatureScheme(SignatureScheme::Code::ECDSA_SHA256),
        SignatureScheme(SignatureScheme::Code::RSA_PSS_RSAE_SHA256)});

    const auto wire = wireOf(ext);
    const std::vector<uint8_t> expected{0x00, 0x04, 0x04, 0x03, 0x08, 0x04};
    EXPECT_EQ(expected, wire);
}

TEST(CertSignatureAlgorithmsTest, EmptySerializeAndEmpty)
{
    CertSignatureAlgorithms ext;

    EXPECT_TRUE(ext.empty());

    std::vector<uint8_t> buf{0xFF, 0xFF};
    const auto written = ext.serialize(Side::Server, nonstd::span<uint8_t>(buf.data(), buf.size()));

    ASSERT_EQ(2u, written);
    EXPECT_EQ(0, buf[0]);
    EXPECT_EQ(0, buf[1]);
}

TEST(CertSignatureAlgorithmsTest, SerializeTooSmallReturnsSentinel)
{
    CertSignatureAlgorithms ext({SignatureScheme(SignatureScheme::Code::EDDSA_25519)});

    std::vector<uint8_t> buf(3); // needs 4
    EXPECT_EQ(kSerializationFailed, ext.serialize(Side::Client, nonstd::span<uint8_t>(buf.data(), buf.size())));
}

TEST(CertSignatureAlgorithmsTest, DeserializeValidList)
{
    const std::vector<uint8_t> wire{0x00, 0x04, 0x04, 0x03, 0x08, 0x09};

    CertSignatureAlgorithms ext;
    ASSERT_EQ(utils::DecodeError::None, ext.deserialize(Side::Client, nonstd::span<const uint8_t>(wire.data(), wire.size())));

    ASSERT_EQ(2u, ext.supportedSchemes().size());
    EXPECT_EQ(SignatureScheme(SignatureScheme::Code::ECDSA_SHA256), ext.supportedSchemes()[0]);
    EXPECT_EQ(SignatureScheme(SignatureScheme::Code::RSA_PSS_PSS_SHA256), ext.supportedSchemes()[1]);
    EXPECT_FALSE(ext.empty());
}

TEST(CertSignatureAlgorithmsTest, RoundTripPreservesOrderAndUnknownCodes)
{
    const std::vector<SignatureScheme> schemes{SignatureScheme(static_cast<uint16_t>(0xFFFF)),
        SignatureScheme(SignatureScheme::Code::EDDSA_448)};

    CertSignatureAlgorithms src(schemes);
    const auto wire = wireOf(src);

    CertSignatureAlgorithms dst;
    ASSERT_EQ(utils::DecodeError::None, dst.deserialize(Side::Server, nonstd::span<const uint8_t>(wire.data(), wire.size())));

    ASSERT_EQ(2u, dst.supportedSchemes().size());
    EXPECT_EQ(0xFFFF, dst.supportedSchemes()[0].wireCode());
    EXPECT_EQ(SignatureScheme(SignatureScheme::Code::EDDSA_448), dst.supportedSchemes()[1]);
}

TEST(CertSignatureAlgorithmsTest, DeserializeRejectsZeroLength)
{
    // serialize() happily emits a 2-byte zero length for an empty list,
    // but deserialize() rejects it: empty extension cannot round-trip
    const std::vector<uint8_t> wire{0x00, 0x00};

    CertSignatureAlgorithms ext({SignatureScheme(SignatureScheme::Code::ECDSA_SHA256)});
    EXPECT_EQ(utils::DecodeError::LengthOutOfRange, ext.deserialize(Side::Client, nonstd::span<const uint8_t>(wire.data(), wire.size())));
    EXPECT_TRUE(ext.empty()); // strong guarantee holds here
}

TEST(CertSignatureAlgorithmsTest, DeserializeRejectsMalformed)
{
    const std::vector<uint8_t> oddLen{0x00, 0x03, 0x04, 0x03, 0x00};
    const std::vector<uint8_t> lenTooBig{0x00, 0x06, 0x04, 0x03};
    const std::vector<uint8_t> tooShort{0x00};
    const std::vector<uint8_t> truncated{0x00, 0x04, 0x04};

    CertSignatureAlgorithms ext;

    EXPECT_EQ(utils::DecodeError::LengthOutOfRange, ext.deserialize(Side::Client, nonstd::span<const uint8_t>(oddLen.data(), oddLen.size())));
    EXPECT_EQ(utils::DecodeError::LengthOutOfRange, ext.deserialize(Side::Client, nonstd::span<const uint8_t>(lenTooBig.data(), lenTooBig.size())));
    EXPECT_EQ(utils::DecodeError::NotEnoughBytes, ext.deserialize(Side::Client, nonstd::span<const uint8_t>(tooShort.data(), tooShort.size())));
    EXPECT_EQ(utils::DecodeError::LengthOutOfRange, ext.deserialize(Side::Client, nonstd::span<const uint8_t>(truncated.data(), truncated.size())));

    EXPECT_TRUE(ext.empty());
}

TEST(CertSignatureAlgorithmsTest, StaticTypeAndEmptyAfterClearOnFailure)
{
    EXPECT_EQ(ExtensionCode::CertSignatureAlgorithms, CertSignatureAlgorithms::staticType());

    const std::vector<uint8_t> good{0x00, 0x02, 0x04, 0x03};
    const std::vector<uint8_t> bad{0x00, 0x02, 0x04};

    CertSignatureAlgorithms ext;
    ASSERT_EQ(utils::DecodeError::None, ext.deserialize(Side::Client, nonstd::span<const uint8_t>(good.data(), good.size())));
    ASSERT_EQ(1u, ext.supportedSchemes().size());

    EXPECT_EQ(utils::DecodeError::LengthOutOfRange, ext.deserialize(Side::Client, nonstd::span<const uint8_t>(bad.data(), bad.size())));
    EXPECT_TRUE(ext.empty());
}
