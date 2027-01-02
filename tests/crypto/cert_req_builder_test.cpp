#include <gtest/gtest.h>

#include <openssl/x509v3.h>

#include <snet/crypto/asymm_key.hpp>
#include <snet/crypto/rsa_asymm_key.hpp>
#include <snet/crypto/cert_name.hpp>
#include <snet/crypto/cert_name_builder.hpp>
#include <snet/crypto/cert_request.hpp>
#include <snet/crypto/cert_req_builder.hpp>
#include <snet/crypto/exception.hpp>

using namespace snet;
using namespace snet::crypto;

class CertReqBuilderTest : public testing::Test
{
public:
    void SetUp() override
    {
        ASSERT_NO_THROW(key_ = RsaAsymmKey::generate(2048));
    }

protected:
    KeyPtr key_;
};

TEST_F(CertReqBuilderTest, BuildMinimalCsr)
{
    X509NamePtr name;
    ASSERT_NO_THROW(name = CertNameBuilder::fromString("CN=CSR Test"));

    CertReqBuilder builder;
    X509ReqPtr csr;
    ASSERT_NO_THROW(
        csr = builder.setVersion(CertReqVersion::V1).setSubjectName(name).setPublicKey(key_).signWith(key_).build());

    ASSERT_NE(nullptr, csr.get());
    EXPECT_EQ(CertReqVersion::V1, CertRequest::version(csr));
    ASSERT_TRUE(CertName::isEqual(CertRequest::subjectName(csr), name));
    ASSERT_TRUE(AsymmKey::isEqual(key_, CertRequest::publicKey(csr)));
    EXPECT_TRUE(CertRequest::verify(csr, key_));
}

TEST_F(CertReqBuilderTest, BuildWithSubjectString)
{
    CertReqBuilder builder;
    X509ReqPtr csr;
    ASSERT_NO_THROW(csr = builder.setVersion(CertReqVersion::V1).setSubjectName("CN=String Subject").setPublicKey(key_).signWith(key_).build());

    X509NamePtr expected;
    ASSERT_NO_THROW(expected = CertNameBuilder::fromString("CN=String Subject"));
    EXPECT_TRUE(CertName::isEqual(CertRequest::subjectName(csr), expected));
    EXPECT_TRUE(CertRequest::verify(csr, key_));
}

TEST_F(CertReqBuilderTest, BuildWithExtensions)
{
    CertReqBuilder builder;
    X509ReqPtr csr;
    ASSERT_NO_THROW(csr = builder.setVersion(CertReqVersion::V1).setSubjectName("CN=Ext CSR")
                                .setPublicKey(key_)
                                .addExtension(NID_basic_constraints, "critical,CA:FALSE")
                                .addExtension("keyUsage", "critical,digitalSignature")
                                .signWith(key_)
                                .build());

    EXPECT_TRUE(CertRequest::verify(csr, key_));

    CertExtOwningStackPtr exts;
    ASSERT_NO_THROW(exts = CertRequest::extensions(csr));
    ASSERT_NE(nullptr, exts.get());
    ASSERT_EQ(2, sk_X509_EXTENSION_num(exts.get()));

    EXPECT_EQ(NID_basic_constraints, OBJ_obj2nid(X509_EXTENSION_get_object(sk_X509_EXTENSION_value(exts.get(), 0))));
    EXPECT_EQ(NID_key_usage, OBJ_obj2nid(X509_EXTENSION_get_object(sk_X509_EXTENSION_value(exts.get(), 1))));
}

TEST_F(CertReqBuilderTest, BuildWithoutSigningKeyThrows)
{
    CertReqBuilder builder;

    EXPECT_THROW(builder.setVersion(CertReqVersion::V1).setSubjectName("CN=No Key").setPublicKey(key_).build(), CryptoException);
}

TEST_F(CertReqBuilderTest, BuildWithoutPublicKeyThrows)
{
    CertReqBuilder builder;

    EXPECT_THROW(builder.setVersion(CertReqVersion::V1).setSubjectName("CN=No Pubkey").signWith(key_).build(), CryptoException);
}

TEST_F(CertReqBuilderTest, InvalidExtensionThrowsWithDescriptiveMessage)
{
    // X509V3_EXT_conf returns nullptr for a bad name/value; addExtension
    // reports that as an invalid extension, not as an "allocation error"
    CertReqBuilder builder;

    try
    {
        builder.addExtension("noSuchExtension", "whatever");
        FAIL() << "expected CryptoException";
    }
    catch (const CryptoException& e)
    {
        EXPECT_NE(std::string(e.what()).find("extension"), std::string::npos);
    }
}

TEST_F(CertReqBuilderTest, BuilderIsReusableAfterBuild)
{
    CertReqBuilder builder;

    X509ReqPtr first;
    ASSERT_NO_THROW(first = builder.setVersion(CertReqVersion::V1).setSubjectName("CN=First").setPublicKey(key_).signWith(key_).build());
    ASSERT_NE(nullptr, first.get());

    X509ReqPtr second;
    ASSERT_NO_THROW(second = builder.setVersion(CertReqVersion::V1).setSubjectName("CN=Second").setPublicKey(key_).signWith(key_).build());
    ASSERT_NE(nullptr, second.get());

    // build() resets the request, so the second CSR must not carry the
    // first subject and must not duplicate extensions
    EXPECT_TRUE(CertRequest::verify(second, key_));

    X509NamePtr firstSubject = CertRequest::subjectName(first);
    X509NamePtr secondSubject = CertRequest::subjectName(second);
    EXPECT_FALSE(CertName::isEqual(firstSubject, secondSubject));
}

TEST_F(CertReqBuilderTest, ExplicitReset)
{
    CertReqBuilder builder;

    ASSERT_NO_THROW(builder.setSubjectName("CN=Reset Me").addExtension(NID_basic_constraints, "CA:FALSE"));
    ASSERT_NO_THROW(builder.reset());

    X509ReqPtr csr;
    ASSERT_NO_THROW(csr = builder.setVersion(CertReqVersion::V1).setSubjectName("CN=After Reset").setPublicKey(key_).signWith(key_).build());

    CertExtOwningStackPtr exts = CertRequest::extensions(csr);
    EXPECT_TRUE(exts == nullptr || sk_X509_EXTENSION_num(exts.get()) == 0);
    EXPECT_TRUE(CertRequest::verify(csr, key_));
}

TEST_F(CertReqBuilderTest, DefaultVersionMakesCsrVerifiable)
{
    // Impl::reset() sets the PKCS#10 version by default, so a request built
    // without an explicit setVersion is verifiable in memory right away
    CertReqBuilder builder;

    X509ReqPtr csr;
    ASSERT_NO_THROW(csr = builder.setSubjectName("CN=No Version").setPublicKey(key_).signWith(key_).build());

    EXPECT_EQ(0, X509_REQ_get_version(csr));
    EXPECT_TRUE(CertRequest::verify(csr, key_));
}
