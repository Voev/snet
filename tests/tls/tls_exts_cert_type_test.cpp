#include <gtest/gtest.h>

#include <vector>

#include <casket/utils/exception.hpp>

#include <snet/tls/exts/certificate_type.hpp>

using namespace snet;
using namespace snet::tls;

TEST(CertificateTypeNamesTest, ToString)
{
    EXPECT_STREQ("X509", toString(CertificateType::X509));
    EXPECT_STREQ("RawPublicKey", toString(CertificateType::RawPublicKey));
    EXPECT_STREQ("Unknown", toString(static_cast<CertificateType>(1)));
}

TEST(CertificateTypeNamesTest, FromString)
{
    EXPECT_EQ(CertificateType::X509, certificateTypeFromString("X509"));
    EXPECT_EQ(CertificateType::X509, certificateTypeFromString("x509"));
    EXPECT_EQ(CertificateType::RawPublicKey, certificateTypeFromString("RawPublicKey"));
    EXPECT_EQ(CertificateType::RawPublicKey, certificateTypeFromString("rawpublickey"));
}

TEST(CertificateTypeNamesTest, FromStringThrowsOnUnknown)
{
    EXPECT_THROW(certificateTypeFromString("pgp"), casket::RuntimeError);
    EXPECT_THROW(certificateTypeFromString(""), casket::RuntimeError);
}

TEST(ClientCertificateTypeTest, Serialize)
{
    ClientCertificateType ext{{CertificateType::X509, CertificateType::RawPublicKey}};

    std::vector<uint8_t> out(8);
    ASSERT_EQ(3u, ext.serialize(Side::Client, out));
    EXPECT_EQ((std::vector<uint8_t>{2, 0, 2, 0, 0, 0, 0, 0}), out);
}

TEST(ClientCertificateTypeTest, SerializeFailureReturnsZeroNotSentinel_BUG)
{
    // Header documents kSerializationFailed on failure, but
    // detail::serializeCertificateTypes returns plain 0; callers comparing
    // against kSerializationFailed will treat the failure as "0 bytes written"
    ClientCertificateType ext{{CertificateType::X509, CertificateType::RawPublicKey}};

    std::vector<uint8_t> out(2);
    EXPECT_EQ(0u, ext.serialize(Side::Client, out));
}

TEST(ClientCertificateTypeTest, DeserializeRejectsValidNonEmptyList_BUG)
{
    // parseCertificateTypes (client branch) checks
    // `remaining_bytes() != typeBytes.size()`, but remaining after reading the
    // value is the TRAILING byte count (0 for well-formed input), not the
    // value length. Any non-empty advertised list is rejected with
    // LengthOutOfRange: the client certificate_type extension cannot be parsed
    std::vector<uint8_t> data = {2, 0, 2};

    ClientCertificateType ext;
    EXPECT_NE(utils::DecodeError::None, ext.deserialize(Side::Client, data));
    EXPECT_TRUE(ext.types().empty());
}

TEST(ClientCertificateTypeTest, DeserializeAcceptsEmptyList)
{
    std::vector<uint8_t> data = {0};

    ClientCertificateType ext;
    ASSERT_EQ(utils::DecodeError::None, ext.deserialize(Side::Client, data));
    EXPECT_TRUE(ext.types().empty());
}

TEST(ClientCertificateTypeTest, DeserializeTrailingBytesWithMatchingCountStillFails)
{
    // When the trailing count equals the value size the broken length check
    // passes and the values are pushed, but assert_done() still rejects the
    // input — and the partial state is left behind (no strong guarantee)
    std::vector<uint8_t> data = {2, 0, 2, 0xFF, 0xFF};

    ClientCertificateType ext;
    EXPECT_NE(utils::DecodeError::None, ext.deserialize(Side::Client, data));
    EXPECT_FALSE(ext.types().empty());
}

TEST(ClientCertificateTypeTest, DeserializeRejectsTrailingBytes)
{
    std::vector<uint8_t> data = {2, 0, 2, 0xFF};

    ClientCertificateType ext;
    EXPECT_NE(utils::DecodeError::None, ext.deserialize(Side::Client, data));
    EXPECT_TRUE(ext.types().empty());
}

TEST(ClientCertificateTypeTest, DeserializeRejectsTruncatedList)
{
    std::vector<uint8_t> data = {2, 0};

    ClientCertificateType ext;
    EXPECT_NE(utils::DecodeError::None, ext.deserialize(Side::Client, data));
    EXPECT_TRUE(ext.types().empty());
}

TEST(ClientCertificateTypeTest, RoundTripBrokenByDeserializeBug)
{
    // Serialization works, but the deserializer rejects the produced
    // non-empty list (see DeserializeRejectsValidNonEmptyList_BUG)
    ClientCertificateType original{{CertificateType::RawPublicKey, CertificateType::X509}};

    std::vector<uint8_t> wire(8);
    ASSERT_EQ(3u, original.serialize(Side::Client, wire));

    ClientCertificateType parsed;
    const nonstd::span<const uint8_t> exact{wire.data(), 3};
    EXPECT_NE(utils::DecodeError::None, parsed.deserialize(Side::Client, exact));
}

TEST(ClientCertificateTypeTest, SelectionFirstServerPreferenceWins)
{
    ClientCertificateType client{{CertificateType::X509, CertificateType::RawPublicKey}};
    const std::vector<CertificateType> pref{CertificateType::RawPublicKey, CertificateType::X509};

    ClientCertificateType selected(client, pref);

    ASSERT_EQ(1u, selected.types().size());
    EXPECT_EQ(CertificateType::RawPublicKey, selected.selectedCertificateType());
}

TEST(ClientCertificateTypeTest, SelectionWithoutMatchIsEmptyButNotEmptyFlag_BUG)
{
    ClientCertificateType client{{CertificateType::X509}};
    const std::vector<CertificateType> pref{CertificateType::RawPublicKey};

    ClientCertificateType selected(client, pref);

    EXPECT_TRUE(selected.types().empty());
    // The ctor comment in src/tls/exts/certificate_type.cpp claims empty()
    // returns true here, but empty() only recognizes a single-X509 list,
    // so the "omit the extension" decision cannot be made from empty()
    EXPECT_FALSE(selected.empty());
}

TEST(ClientCertificateTypeTest, EmptyFlagOnlyForSingleX509)
{
    ClientCertificateType x509Only{{CertificateType::X509}};
    ClientCertificateType rawOnly{{CertificateType::RawPublicKey}};
    ClientCertificateType both{{CertificateType::X509, CertificateType::RawPublicKey}};

    EXPECT_TRUE(x509Only.empty());
    EXPECT_FALSE(rawOnly.empty());
    EXPECT_FALSE(both.empty());
}

TEST(ClientCertificateTypeTest, ValidateSelection)
{
    ClientCertificateType client{{CertificateType::X509, CertificateType::RawPublicKey}};

    ClientCertificateType good{{CertificateType::RawPublicKey}};
    EXPECT_EQ(utils::DecodeError::None, client.validateSelection(good));

    ClientCertificateType notOffered{{CertificateType::X509}};
    ClientCertificateType clientX509Only{{CertificateType::RawPublicKey}};
    EXPECT_NE(utils::DecodeError::None, clientX509Only.validateSelection(notOffered));

    ClientCertificateType twoTypes{{CertificateType::X509, CertificateType::RawPublicKey}};
    EXPECT_NE(utils::DecodeError::None, client.validateSelection(twoTypes));
}

TEST(ServerCertificateTypeTest, SerializeSingleByte)
{
    ServerCertificateType ext{{CertificateType::RawPublicKey}};

    std::vector<uint8_t> out(4);
    ASSERT_EQ(1u, ext.serialize(Side::Server, out));
    EXPECT_EQ(2, out[0]);
}

TEST(ServerCertificateTypeTest, SerializeRejectsMultipleTypes)
{
    ServerCertificateType ext{{CertificateType::X509, CertificateType::RawPublicKey}};

    std::vector<uint8_t> out(4);
    EXPECT_EQ(0u, ext.serialize(Side::Server, out));
}

TEST(ServerCertificateTypeTest, DeserializeSingleByte)
{
    std::vector<uint8_t> data = {0};

    ServerCertificateType ext;
    ASSERT_EQ(utils::DecodeError::None, ext.deserialize(Side::Server, data));
    ASSERT_EQ(1u, ext.types().size());
    EXPECT_EQ(CertificateType::X509, ext.selectedCertificateType());
}

TEST(ServerCertificateTypeTest, DeserializeRejectsExtraBytes)
{
    std::vector<uint8_t> data = {0, 1};

    ServerCertificateType ext;
    EXPECT_NE(utils::DecodeError::None, ext.deserialize(Side::Server, data));
}

TEST(ServerCertificateTypeTest, DeserializeFailureLeavesPartialState_BUG)
{
    // Header promises "on failure the object is left empty (strong
    // guarantee)", but the parsed byte stays in the vector: the error path
    // does not roll out the partial parse
    std::vector<uint8_t> data = {0, 1};

    ServerCertificateType ext;
    EXPECT_NE(utils::DecodeError::None, ext.deserialize(Side::Server, data));
    EXPECT_FALSE(ext.types().empty());
}

TEST(ServerCertificateTypeTest, DeserializeAcceptsUnknownCode)
{
    // The wire field is any byte; unregistered values pass through parsing
    std::vector<uint8_t> data = {0x05};

    ServerCertificateType ext;
    ASSERT_EQ(utils::DecodeError::None, ext.deserialize(Side::Server, data));
    EXPECT_EQ(5, static_cast<int>(ext.selectedCertificateType()));
}

TEST(ServerCertificateTypeTest, SelectedTypeDefaultsToX509)
{
    ServerCertificateType empty;

    EXPECT_EQ(CertificateType::X509, empty.selectedCertificateType());
}
