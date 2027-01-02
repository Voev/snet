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

TEST(ClientCertificateTypeTest, SerializeFailureReturnsSentinel)
{
    // detail::serializeCertificateTypes reports failures with the
    // kSerializationFailed sentinel, as the header documents
    ClientCertificateType ext{{CertificateType::X509, CertificateType::RawPublicKey}};

    std::vector<uint8_t> out(2);
    EXPECT_EQ(kSerializationFailed, ext.serialize(Side::Client, out));
}

TEST(ClientCertificateTypeTest, DeserializeAcceptsValidNonEmptyList)
{
    std::vector<uint8_t> data = {2, 0, 2};

    ClientCertificateType ext;
    ASSERT_EQ(utils::DecodeError::None, ext.deserialize(Side::Client, data));
    ASSERT_EQ(2u, ext.types().size());
    EXPECT_EQ(CertificateType::X509, ext.types()[0]);
    EXPECT_EQ(CertificateType::RawPublicKey, ext.types()[1]);
}

TEST(ClientCertificateTypeTest, DeserializeAcceptsEmptyList)
{
    std::vector<uint8_t> data = {0};

    ClientCertificateType ext;
    ASSERT_EQ(utils::DecodeError::None, ext.deserialize(Side::Client, data));
    EXPECT_TRUE(ext.types().empty());
}

TEST(ClientCertificateTypeTest, DeserializeRejectsTrailingBytesWithMatchingCount)
{
    // Trailing bytes are rejected by assert_done() and the partial parse is
    // rolled back (strong guarantee)
    std::vector<uint8_t> data = {2, 0, 2, 0xFF, 0xFF};

    ClientCertificateType ext;
    EXPECT_NE(utils::DecodeError::None, ext.deserialize(Side::Client, data));
    EXPECT_TRUE(ext.types().empty());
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

TEST(ClientCertificateTypeTest, RoundTrip)
{
    ClientCertificateType original{{CertificateType::RawPublicKey, CertificateType::X509}};

    std::vector<uint8_t> wire(8);
    ASSERT_EQ(3u, original.serialize(Side::Client, wire));

    ClientCertificateType parsed;
    const nonstd::span<const uint8_t> exact{wire.data(), 3};
    ASSERT_EQ(utils::DecodeError::None, parsed.deserialize(Side::Client, exact));
    ASSERT_EQ(2u, parsed.types().size());
    EXPECT_EQ(CertificateType::RawPublicKey, parsed.types()[0]);
    EXPECT_EQ(CertificateType::X509, parsed.types()[1]);
}

TEST(ClientCertificateTypeTest, SelectionFirstServerPreferenceWins)
{
    ClientCertificateType client{{CertificateType::X509, CertificateType::RawPublicKey}};
    const std::vector<CertificateType> pref{CertificateType::RawPublicKey, CertificateType::X509};

    ClientCertificateType selected(client, pref);

    ASSERT_EQ(1u, selected.types().size());
    EXPECT_EQ(CertificateType::RawPublicKey, selected.selectedCertificateType());
}

TEST(ClientCertificateTypeTest, SelectionWithoutMatchIsEmpty)
{
    ClientCertificateType client{{CertificateType::X509}};
    const std::vector<CertificateType> pref{CertificateType::RawPublicKey};

    ClientCertificateType selected(client, pref);

    EXPECT_TRUE(selected.types().empty());
    // empty() recognizes the no-match result, so the "omit the extension"
    // decision can be made from empty()
    EXPECT_TRUE(selected.empty());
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
    EXPECT_EQ(kSerializationFailed, ext.serialize(Side::Server, out));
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

TEST(ServerCertificateTypeTest, DeserializeFailureLeavesNoPartialState)
{
    // The header promises "on failure the object is left empty (strong
    // guarantee)": the error path rolls the partial parse back
    std::vector<uint8_t> data = {0, 1};

    ServerCertificateType ext;
    EXPECT_NE(utils::DecodeError::None, ext.deserialize(Side::Server, data));
    EXPECT_TRUE(ext.types().empty());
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
