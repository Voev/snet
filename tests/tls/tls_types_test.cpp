#include <gtest/gtest.h>

#include <snet/tls/types.hpp>

using namespace snet::tls;

TEST(TlsTypesToStringTest, RecordType)
{
    EXPECT_EQ("ChangeCipherSpec", toString(RecordType::ChangeCipherSpec));
    EXPECT_EQ("Alert", toString(RecordType::Alert));
    EXPECT_EQ("Handshake", toString(RecordType::Handshake));
    EXPECT_EQ("ApplicationData", toString(RecordType::ApplicationData));
    EXPECT_EQ("None", toString(static_cast<RecordType>(99)));
}

TEST(TlsTypesToStringTest, RecordTypeUnmappedValues_BUG)
{
    // toString has no cases for Invalid and Heartbeat: both report "None",
    // losing the distinction between a null type and a real Heartbeat record
    EXPECT_EQ("None", toString(RecordType::Invalid));
    EXPECT_EQ("None", toString(RecordType::Heartbeat));
}

TEST(TlsTypesToStringTest, HandshakeType)
{
    EXPECT_EQ("HelloRequest", toString(HandshakeType::HelloRequestCode));
    EXPECT_EQ("ClientHello", toString(HandshakeType::ClientHelloCode));
    EXPECT_EQ("ServerHello", toString(HandshakeType::ServerHelloCode));
    EXPECT_EQ("HelloVerifyRequest", toString(HandshakeType::HelloVerifyRequestCode));
    EXPECT_EQ("NewSessionTicket", toString(HandshakeType::NewSessionTicketCode));
    EXPECT_EQ("EndOfEarlyData", toString(HandshakeType::EndOfEarlyDataCode));
    EXPECT_EQ("EncryptedExtensions", toString(HandshakeType::EncryptedExtensionsCode));
    EXPECT_EQ("Certificate", toString(HandshakeType::CertificateCode));
    EXPECT_EQ("ServerKeyExchange", toString(HandshakeType::ServerKeyExchangeCode));
    EXPECT_EQ("CertificateRequest", toString(HandshakeType::CertificateRequestCode));
    EXPECT_EQ("ServerHelloDone", toString(HandshakeType::ServerHelloDoneCode));
    EXPECT_EQ("CertificateVerify", toString(HandshakeType::CertificateVerifyCode));
    EXPECT_EQ("ClientKeyExchange", toString(HandshakeType::ClientKeyExchangeCode));
    EXPECT_EQ("Finished", toString(HandshakeType::FinishedCode));
    EXPECT_EQ("KeyUpdate", toString(HandshakeType::KeyUpdateCode));
    EXPECT_EQ("HelloRetryRequest", toString(HandshakeType::HelloRetryRequestCode));
    EXPECT_EQ("HandshakeCCS", toString(HandshakeType::HandshakeCCSCode));
    EXPECT_EQ("None", toString(HandshakeType::NoneCode));
}

TEST(TlsTypesToStringTest, HandshakeTypeUnknown)
{
    EXPECT_EQ("None", toString(static_cast<HandshakeType>(100)));
}
