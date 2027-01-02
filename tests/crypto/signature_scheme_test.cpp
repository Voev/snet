#include <gtest/gtest.h>

#include <openssl/obj_mac.h>

#include <snet/crypto/rsa_asymm_key.hpp>
#include <snet/crypto/signature_scheme.hpp>

using namespace snet::crypto;

TEST(SignatureSchemeTest, WireCodeAndEquality)
{
    SignatureScheme s(static_cast<uint16_t>(SignatureScheme::Code::RSA_PKCS1_SHA256));

    EXPECT_EQ(0x0401, s.wireCode());
    EXPECT_TRUE(s.isSet());
    EXPECT_TRUE(s == SignatureScheme(SignatureScheme::Code::RSA_PKCS1_SHA256));
    EXPECT_TRUE(s != SignatureScheme());
    EXPECT_FALSE(SignatureScheme().isSet());
}

TEST(SignatureSchemeTest, ToString)
{
    EXPECT_EQ("RSA_PKCS1_SHA256", SignatureScheme(SignatureScheme::Code::RSA_PKCS1_SHA256).toString());
    EXPECT_EQ("ECDSA_SHA384", SignatureScheme(SignatureScheme::Code::ECDSA_SHA384).toString());
    EXPECT_EQ("EDDSA_25519", SignatureScheme(SignatureScheme::Code::EDDSA_25519).toString());
    EXPECT_EQ("RSA_PSS_RSAE_SHA512", SignatureScheme(SignatureScheme::Code::RSA_PSS_RSAE_SHA512).toString());
}

TEST(SignatureSchemeTest, ToStringCopyPasteErrors_BUG)
{
    // SHA224 variants report SHA256 names, and the fallback has a typo
    EXPECT_EQ("DSA_SHA256", SignatureScheme(SignatureScheme::Code::DSA_SHA224).toString());
    EXPECT_EQ("ECDSA_SHA256", SignatureScheme(SignatureScheme::Code::ECDSA_SHA224).toString());
    EXPECT_EQ("UKNOWN", SignatureScheme(static_cast<uint16_t>(0x1234)).toString());
}

TEST(SignatureSchemeTest, GetHashAlgorithm)
{
    EXPECT_EQ(SN_md5, SignatureScheme(SignatureScheme::Code::DSA_MD5).getHashAlgorithm());
    EXPECT_EQ(SN_sha1, SignatureScheme(SignatureScheme::Code::RSA_PKCS1_SHA1).getHashAlgorithm());
    EXPECT_EQ(SN_sha224, SignatureScheme(SignatureScheme::Code::ECDSA_SHA224).getHashAlgorithm());
    EXPECT_EQ(SN_sha256, SignatureScheme(SignatureScheme::Code::RSA_PSS_RSAE_SHA256).getHashAlgorithm());
    EXPECT_EQ(SN_sha384, SignatureScheme(SignatureScheme::Code::RSA_PSS_PSS_SHA384).getHashAlgorithm());
    EXPECT_EQ(SN_sha512, SignatureScheme(SignatureScheme::Code::ECDSA_SHA512).getHashAlgorithm());
    EXPECT_EQ(SN_undef, SignatureScheme(SignatureScheme::Code::EDDSA_25519).getHashAlgorithm());
    EXPECT_EQ(SN_undef, SignatureScheme().getHashAlgorithm());
}

TEST(SignatureSchemeTest, GetKeyAlgorithm)
{
    EXPECT_EQ(EVP_PKEY_RSA, SignatureScheme(SignatureScheme::Code::RSA_PKCS1_SHA1).getKeyAlgorithm());
    EXPECT_EQ(EVP_PKEY_DSA, SignatureScheme(SignatureScheme::Code::DSA_SHA256).getKeyAlgorithm());
    EXPECT_EQ(EVP_PKEY_EC, SignatureScheme(SignatureScheme::Code::ECDSA_SHA256).getKeyAlgorithm());
    EXPECT_EQ(EVP_PKEY_RSA_PSS, SignatureScheme(SignatureScheme::Code::RSA_PSS_RSAE_SHA256).getKeyAlgorithm());
    EXPECT_EQ(EVP_PKEY_RSA_PSS, SignatureScheme(SignatureScheme::Code::RSA_PSS_PSS_SHA512).getKeyAlgorithm());
    EXPECT_EQ(EVP_PKEY_ED25519, SignatureScheme(SignatureScheme::Code::EDDSA_25519).getKeyAlgorithm());
    EXPECT_EQ(EVP_PKEY_ED448, SignatureScheme(SignatureScheme::Code::EDDSA_448).getKeyAlgorithm());
    EXPECT_EQ(NID_undef, SignatureScheme().getKeyAlgorithm());
}

TEST(SignatureSchemeTest, GetKeyAlgorithmMissesRsaPkcs1Sha224_BUG)
{
    // the RSA case list omits RSA_PKCS1_SHA224: it reports NID_undef,
    // so isSuitableFor() cannot match it to an RSA key
    EXPECT_EQ(NID_undef, SignatureScheme(SignatureScheme::Code::RSA_PKCS1_SHA224).getKeyAlgorithm());
}

TEST(SignatureSchemeTest, IsSuitableForRsaKey)
{
    auto key = RsaAsymmKey::generate(2048);

    EXPECT_TRUE(SignatureScheme(SignatureScheme::Code::RSA_PKCS1_SHA256).isSuitableFor(key));
    EXPECT_TRUE(SignatureScheme(SignatureScheme::Code::RSA_PSS_RSAE_SHA256).isSuitableFor(key));
    EXPECT_FALSE(SignatureScheme(SignatureScheme::Code::ECDSA_SHA256).isSuitableFor(key));
}

TEST(SignatureSchemeTest, RsaPkcs1Sha224NeverMatchesAnyKey_BUG)
{
    auto key = RsaAsymmKey::generate(2048);

    // getKeyAlgorithm() omits RSA_PKCS1_SHA224 -> NID_undef ("UNDEF"),
    // so isSuitableFor() can never match it to a key: the scheme is
    // silently unusable even though the key and digest are fine
    EXPECT_FALSE(SignatureScheme(SignatureScheme::Code::RSA_PKCS1_SHA224).isSuitableFor(key));
    EXPECT_FALSE(SignatureScheme().isSuitableFor(key));
}

TEST(SignatureSchemeTest, SupportedSchemes)
{
    auto schemes = SignatureScheme::supportedSchemes();

    ASSERT_FALSE(schemes.empty());

    bool hasEcdsa = false;
    bool hasPkcs1 = false;
    for (const auto& s : schemes)
    {
        if (s == SignatureScheme(SignatureScheme::Code::ECDSA_SHA256))
            hasEcdsa = true;
        if (s == SignatureScheme(SignatureScheme::Code::RSA_PKCS1_SHA256))
            hasPkcs1 = true;
    }

    // default policy: ECDSA/EdDSA/PSS only, legacy PKCS#1 not advertised
    EXPECT_TRUE(hasEcdsa);
    EXPECT_FALSE(hasPkcs1);
}
