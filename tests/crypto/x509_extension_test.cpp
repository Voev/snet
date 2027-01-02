#include <gtest/gtest.h>

#include <openssl/x509v3.h>

#include <cstring>
#include <vector>

#include <snet/crypto/extension.hpp>

using namespace snet::crypto;

TEST(X509ExtensionTest, CreateAndViewRoundTrip)
{
    X509Extension xcu;

    std::vector<uint8_t> value{0x30, 0x00}; // DER SEQUENCE (empty)
    auto ext = xcu.create(NID_basic_constraints, nonstd::span<uint8_t>(value.data(), value.size()), true);

    ASSERT_NE(nullptr, ext.get());
    EXPECT_EQ(1, X509_EXTENSION_get_critical(ext.get()));
    EXPECT_EQ(0, OBJ_cmp(X509_EXTENSION_get_object(ext.get()), OBJ_nid2obj(NID_basic_constraints)));

    const auto seen = xcu.view(ext.get());
    ASSERT_EQ(value.size(), seen.size());
    EXPECT_EQ(0, std::memcmp(value.data(), seen.data(), value.size()));
}

TEST(X509ExtensionTest, NonCriticalFlagAndEmptyValue)
{
    X509Extension xcu;

    auto ext = xcu.create(NID_subject_alt_name, nonstd::span<uint8_t>(), false);

    ASSERT_NE(nullptr, ext.get());
    EXPECT_EQ(0, X509_EXTENSION_get_critical(ext.get()));

    const auto seen = xcu.view(ext.get());
    EXPECT_EQ(0u, seen.size());
}

TEST(X509ExtensionTest, CreateWithInvalidNidThrows)
{
    X509Extension xcu;

    std::vector<uint8_t> value{0x01, 0x02};
    EXPECT_THROW(xcu.create(-1, nonstd::span<uint8_t>(value.data(), value.size()), false), std::exception);
}
