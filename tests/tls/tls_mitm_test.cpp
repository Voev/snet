#include <gtest/gtest.h>
#include <snet/tls.hpp>
#include <snet/tls_ex.hpp>

#include <vector>
#include <string_view>

#include <snet/crypto/pointers.hpp>
#include <snet/crypto/rand.hpp>
#include <snet/crypto/cert.hpp>
#include <snet/crypto/cert_authority.hpp>
#include <snet/crypto/rsa_asymm_key.hpp>
#include <snet/crypto/cert_forger.hpp>

#include <snet/utils/print_hex.hpp>

using namespace snet::crypto;
using namespace snet::tls;

static constexpr std::size_t kDefaultBufferSize{4096};

struct TLSAsymmKeyParam
{
    bool useRsaPss;
};

struct TLSMitmTestParam
{
    ConfigBuilder::CommandList clientCmds;
    ConfigBuilder::CommandList serverCmds;
    TLSAsymmKeyParam serverKey;
    bool expectHelloRetryRequest{false};
    bool expectDhe{false};
};

class TLSMitmTest : public testing::TestWithParam<TLSMitmTestParam>
{
public:
    TLSMitmTest()
        : ca_(RsaAsymmKey::generate(2048), "CN=Test Root CA")
    {
    }

    ~TLSMitmTest() = default;

    void SetUp() override
    {
        clientSettings_.setSecurityLevel(SecurityLevel::Level0);
        serverSettings_.setSecurityLevel(SecurityLevel::Level0);

        ASSERT_NO_THROW(serverKey_ = RsaAsymmKey::generate(2048, GetParam().serverKey.useRsaPss));
        ASSERT_NO_THROW(serverCert_ = ca_.sign("CN=Test Server", serverKey_));

        ASSERT_NO_THROW(serverSettings_.useCertificate(serverCert_));
        ASSERT_NO_THROW(serverSettings_.usePrivateKey(serverKey_));
        // DHE suites (param /4) need DH parameters; use the built-in ones like
        // s_server does.
        ASSERT_NO_THROW(serverSettings_.setDhAuto(true));

        ConfigBuilder builder;
        for (auto& param : GetParam().clientCmds)
        {
            builder.addCommand(param.name, param.value);
        }
        builder.apply(clientSettings_, SSL_CONF_FLAG_CLIENT | SSL_CONF_FLAG_SHOW_ERRORS | SSL_CONF_FLAG_FILE);

        builder.clear();
        for (auto& param : GetParam().serverCmds)
        {
            builder.addCommand(param.name, param.value);
        }
        builder.apply(serverSettings_, SSL_CONF_FLAG_SERVER | SSL_CONF_FLAG_SHOW_ERRORS | SSL_CONF_FLAG_FILE);

        certForger_ = std::make_unique<CertForger>(ca_.getKey(), ca_.getCert());

        ASSERT_NO_THROW(mitmKey_ = RsaAsymmKey::generate(2048, GetParam().serverKey.useRsaPss));
        ASSERT_NO_THROW(mitmCert_ = certForger_->resign(mitmKey_, serverCert_));
    }

    void TearDown() override
    {
    }

protected:
    CertAuthority ca_;
    ClientSettings clientSettings_;
    ServerSettings serverSettings_;
    KeyPtr serverKey_;
    X509CertPtr serverCert_;
    KeyPtr mitmKey_;
    X509CertPtr mitmCert_;
    std::unique_ptr<CertForger> certForger_;
};

TEST_P(TLSMitmTest, IterativeHandshake)
{
    std::error_code ec;

    size_t clientBufferSize{::kDefaultBufferSize};
    size_t serverBufferSize{::kDefaultBufferSize};
    size_t mitmBufferSize{::kDefaultBufferSize};

    std::vector<uint8_t> clientBuffer(clientBufferSize);
    std::vector<uint8_t> serverBuffer(serverBufferSize);
    std::vector<uint8_t> mitmBuffer(mitmBufferSize);

    StateMachine client(clientSettings_);
    StateMachine server(serverSettings_);

    serverBufferSize = 0;

    RecordPool recordPool(64);

    Session mitmClient(recordPool);
    Session mitmServer(recordPool);

    mitmServer.setServerKey(AsymmKey::shallowCopy(mitmKey_));
    mitmServer.setCertificate(1, Cert::shallowCopy(mitmCert_));

    do
    {
        clientBufferSize = clientBuffer.size();
        ASSERT_EQ(Want::Nothing,
                  client.handshake(serverBuffer.data(), serverBufferSize, clientBuffer.data(), &clientBufferSize, ec));
        ASSERT_FALSE(ec) << ec.message();

        // snet::utils::printHex(std::cout, {clientBuffer.data(), clientBufferSize}, "Client Buffer (after)", true);
        ASSERT_EQ(clientBufferSize, mitmServer.readRecords({clientBuffer.data(), clientBufferSize}));

        mitmServer.processPendingRecords(
            0,
            [&recordPool, &mitmClient, &mitmServer](const int8_t sideIndex, Record* record)
            {
                // PrintRecord(sideIndex, &mitmClient, record);

                if (record->getType() == RecordType::Handshake)
                {
                    switch (record->getHandshakeType())
                    {
                    case HandshakeType::ClientHelloCode:
                    {
                        std::array<ProtocolVersion, 5> versionsBuf;
                        auto policy = ClientHelloPolicy::make(mitmServer, versionsBuf);

                        mitmClient.constructClientHello(policy);
                        break;
                    }
                    case HandshakeType::ClientKeyExchangeCode:
                    {
                        mitmClient.constructClientKeyExchange(sideIndex);
                        break;
                    }
                    case HandshakeType::FinishedCode:
                    {
                        mitmClient.constructFinished(sideIndex);
                        break;
                    }
                    default:
                    {
                        break;
                    }
                    }
                }
                else if (record->getType() == RecordType::ChangeCipherSpec)
                {
                    auto modifiedRecord = recordPool.acquire();
                    modifiedRecord->serializeChangeCipherSpec(mitmClient.getRecordVersion());
                    mitmClient.addOutgoingRecord(sideIndex, modifiedRecord);
                }
            });

        clientBufferSize = mitmClient.writeRecords(clientBuffer);
        // snet::utils::printHex(std::cout, {clientBuffer.data(), clientBufferSize}, "Client Buffer (after)", true);

        serverBufferSize = serverBuffer.size();
        ASSERT_EQ(Want::Nothing,
                  server.handshake(clientBuffer.data(), clientBufferSize, serverBuffer.data(), &serverBufferSize, ec));
        ASSERT_FALSE(ec) << ec.message();

        // snet::utils::printHex(std::cout, {serverBuffer.data(), serverBufferSize}, "Server Buffer (before)", true);

        ASSERT_EQ(serverBufferSize, mitmClient.readRecords({serverBuffer.data(), serverBufferSize}));
        mitmClient.processPendingRecords(
            1,
            [&recordPool, &mitmClient, &mitmServer](const int8_t sideIndex, Record* record)
            {
                // PrintRecord(sideIndex, &mitmClient, record);

                if (record->getType() == RecordType::Handshake)
                {
                    switch (record->getHandshakeType())
                    {
                    case HandshakeType::ServerHelloCode:
                    {
                        ServerHello serverHello = record->getHandshake<ServerHello>();

                        if (serverHello.isHelloRetryRequest)
                        {
                            // Keep the server-side transcript in sync with the real
                            // client (RFC 8446 4.4.1) and forward the HelloRetryRequest
                            // unchanged.
                            // Received records carry their bytes in the ciphertext
                            // view, not in getPlaintextOffset().
                            const nonstd::span<const uint8_t> hrrBytes = record->isPlaintext()
                                ? nonstd::span<const uint8_t>(record->getPlaintextOffset())
                                : record->getCiphertext();
                            mitmServer.processHelloRetryRequest(serverHello, hrrBytes);

                            record->serializeHandshake(HandshakeMessage(std::move(serverHello)), sideIndex, mitmServer);
                            record->retain();
                            mitmServer.addOutgoingRecord(sideIndex, record);
                            break;
                        }

                        auto policy = ServerHelloPolicy::make(serverHello, mitmClient);
                        mitmServer.constructServerHello(policy);
                        break;
                    }
                    case HandshakeType::EncryptedExtensionsCode:
                    {
                        auto modifiedRecord = recordPool.acquire();

                        EncryptedExtensions encryptedExtensions = record->getHandshake<EncryptedExtensions>();

                        mitmServer.processEncryptedExtensions(encryptedExtensions);

                        modifiedRecord->serializeHandshake(
                            HandshakeMessage(std::move(encryptedExtensions)), sideIndex, mitmServer);

                        mitmServer.addOutgoingRecord(sideIndex, modifiedRecord);
                        break;
                    }
                    case HandshakeType::CertificateCode:
                    {
                        mitmServer.constructCertificate(sideIndex);
                        break;
                    }
                    case HandshakeType::CertificateVerifyCode:
                    {
                        mitmServer.constructCertificateVerify(sideIndex);
                        break;
                    }
                    case HandshakeType::ServerKeyExchangeCode:
                    {
                        mitmServer.constructServerKeyExchange(sideIndex);
                        break;
                    }
                    case HandshakeType::ServerHelloDoneCode:
                    {
                        mitmServer.constructServerHelloDone(sideIndex);
                        break;
                    }
                    case HandshakeType::FinishedCode:
                    {
                        mitmServer.constructFinished(sideIndex);
                        break;
                    }
                    case HandshakeType::NewSessionTicketCode:
                    default:
                    {
                        /// skip construction
                        break;
                    }
                    } /// switch
                }
                else if (record->getType() == RecordType::ChangeCipherSpec)
                {
                    auto modifiedRecord = recordPool.acquire();
                    modifiedRecord->serializeChangeCipherSpec(mitmServer.getRecordVersion());
                    mitmServer.addOutgoingRecord(sideIndex, modifiedRecord);
                }
                else if (record->getType() == RecordType::ApplicationData)
                {
                    /// @todo: write decrypted data...
                }
            });

        serverBufferSize = mitmServer.writeRecords(serverBuffer);
        // snet::utils::printHex(std::cout, {serverBuffer.data(), serverBufferSize}, "Server Buffer (after)", true);

    } while (!client.afterHandshake());

    ASSERT_TRUE(server.afterHandshake());

    if (GetParam().expectHelloRetryRequest)
    {
        EXPECT_EQ(mitmClient.getHelloRetryRequestGroup(), GroupParams::SECP384R1);
        EXPECT_FALSE(mitmClient.isHelloRetryRequestPending());
    }

    if (GetParam().expectDhe)
    {
        ASSERT_NE(mitmClient.getInfo().cipherSuite, nullptr);
        ASSERT_NE(mitmServer.getInfo().cipherSuite, nullptr);
        EXPECT_EQ(std::string_view(SSL_CIPHER_get_name(mitmClient.getInfo().cipherSuite)), "DHE-RSA-AES256-GCM-SHA384");
        EXPECT_EQ(std::string_view(SSL_CIPHER_get_name(mitmServer.getInfo().cipherSuite)), "DHE-RSA-AES256-GCM-SHA384");
    }
}

TEST_P(TLSMitmTest, ApplicationDataAndAlertExchange)
{
    std::error_code ec;

    size_t clientBufferSize{::kDefaultBufferSize};
    size_t serverBufferSize{::kDefaultBufferSize};

    std::vector<uint8_t> clientBuffer(clientBufferSize);
    std::vector<uint8_t> serverBuffer(serverBufferSize);

    StateMachine client(clientSettings_);
    StateMachine server(serverSettings_);

    serverBufferSize = 0;

    RecordPool recordPool(64);

    Session mitmClient(recordPool);
    Session mitmServer(recordPool);

    mitmServer.setServerKey(AsymmKey::shallowCopy(mitmKey_));
    mitmServer.setCertificate(1, Cert::shallowCopy(mitmCert_));

    do
    {
        clientBufferSize = clientBuffer.size();
        ASSERT_EQ(Want::Nothing,
                  client.handshake(serverBuffer.data(), serverBufferSize, clientBuffer.data(), &clientBufferSize, ec));
        ASSERT_FALSE(ec) << ec.message();

        ASSERT_EQ(clientBufferSize, mitmServer.readRecords({clientBuffer.data(), clientBufferSize}));

        mitmServer.processPendingRecords(
            0,
            [&recordPool, &mitmClient, &mitmServer](const int8_t sideIndex, Record* record)
            {
                if (record->getType() == RecordType::Handshake)
                {
                    switch (record->getHandshakeType())
                    {
                    case HandshakeType::ClientHelloCode:
                    {
                        std::array<ProtocolVersion, 5> versionsBuf;
                        auto policy = ClientHelloPolicy::make(mitmServer, versionsBuf);

                        mitmClient.constructClientHello(policy);
                        break;
                    }
                    case HandshakeType::ClientKeyExchangeCode:
                    {
                        mitmClient.constructClientKeyExchange(sideIndex);
                        break;
                    }
                    case HandshakeType::FinishedCode:
                    {
                        mitmClient.constructFinished(sideIndex);
                        break;
                    }
                    default:
                    {
                        break;
                    }
                    }
                }
                else if (record->getType() == RecordType::ChangeCipherSpec)
                {
                    auto modifiedRecord = recordPool.acquire();
                    modifiedRecord->serializeChangeCipherSpec(mitmClient.getRecordVersion());
                    mitmClient.addOutgoingRecord(sideIndex, modifiedRecord);
                }
            });

        clientBufferSize = mitmClient.writeRecords(clientBuffer);

        serverBufferSize = serverBuffer.size();
        ASSERT_EQ(Want::Nothing,
                  server.handshake(clientBuffer.data(), clientBufferSize, serverBuffer.data(), &serverBufferSize, ec));
        ASSERT_FALSE(ec) << ec.message();

        ASSERT_EQ(serverBufferSize, mitmClient.readRecords({serverBuffer.data(), serverBufferSize}));
        mitmClient.processPendingRecords(
            1,
            [&recordPool, &mitmClient, &mitmServer](const int8_t sideIndex, Record* record)
            {
                if (record->getType() == RecordType::Handshake)
                {
                    switch (record->getHandshakeType())
                    {
                    case HandshakeType::ServerHelloCode:
                    {
                        ServerHello serverHello = record->getHandshake<ServerHello>();

                        if (serverHello.isHelloRetryRequest)
                        {
                            // Keep the server-side transcript in sync with the real
                            // client (RFC 8446 4.4.1) and forward the HelloRetryRequest
                            // unchanged.
                            // Received records carry their bytes in the ciphertext
                            // view, not in getPlaintextOffset().
                            const nonstd::span<const uint8_t> hrrBytes = record->isPlaintext()
                                ? nonstd::span<const uint8_t>(record->getPlaintextOffset())
                                : record->getCiphertext();
                            mitmServer.processHelloRetryRequest(serverHello, hrrBytes);

                            record->serializeHandshake(HandshakeMessage(std::move(serverHello)), sideIndex, mitmServer);
                            record->retain();
                            mitmServer.addOutgoingRecord(sideIndex, record);
                            break;
                        }

                        auto policy = ServerHelloPolicy::make(serverHello, mitmClient);
                        mitmServer.constructServerHello(policy);
                        break;
                    }
                    case HandshakeType::EncryptedExtensionsCode:
                    {
                        auto modifiedRecord = recordPool.acquire();

                        EncryptedExtensions encryptedExtensions = record->getHandshake<EncryptedExtensions>();

                        mitmServer.processEncryptedExtensions(encryptedExtensions);

                        modifiedRecord->serializeHandshake(
                            HandshakeMessage(std::move(encryptedExtensions)), sideIndex, mitmServer);

                        mitmServer.addOutgoingRecord(sideIndex, modifiedRecord);
                        break;
                    }
                    case HandshakeType::CertificateCode:
                    {
                        mitmServer.constructCertificate(sideIndex);
                        break;
                    }
                    case HandshakeType::CertificateVerifyCode:
                    {
                        mitmServer.constructCertificateVerify(sideIndex);
                        break;
                    }
                    case HandshakeType::ServerKeyExchangeCode:
                    {
                        mitmServer.constructServerKeyExchange(sideIndex);
                        break;
                    }
                    case HandshakeType::ServerHelloDoneCode:
                    {
                        mitmServer.constructServerHelloDone(sideIndex);
                        break;
                    }
                    case HandshakeType::FinishedCode:
                    {
                        mitmServer.constructFinished(sideIndex);
                        break;
                    }
                    case HandshakeType::NewSessionTicketCode:
                    default:
                    {
                        break;
                    }
                    }
                }
                else if (record->getType() == RecordType::ChangeCipherSpec)
                {
                    auto modifiedRecord = recordPool.acquire();
                    modifiedRecord->serializeChangeCipherSpec(mitmServer.getRecordVersion());
                    mitmServer.addOutgoingRecord(sideIndex, modifiedRecord);
                }
            });

        serverBufferSize = mitmServer.writeRecords(serverBuffer);

    } while (!client.afterHandshake());

    ASSERT_TRUE(server.afterHandshake());

    // Client -> server application data: the real client sends it, the MITM pair
    // decrypts it on the mitmServer side and re-encrypts it via mitmClient.
    std::vector<uint8_t> payload(1024);
    Rand::generate(payload);

    clientBufferSize = clientBuffer.size();
    ASSERT_EQ(Want::Nothing, client.encrypt(payload.data(), payload.size(), clientBuffer.data(), &clientBufferSize, ec));
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_GT(clientBufferSize, 0u);

    ASSERT_EQ(clientBufferSize, mitmServer.readRecords({clientBuffer.data(), clientBufferSize}));

    bool relayedUp = false;
    mitmServer.processPendingRecords(
        0,
        [&mitmClient, &relayedUp](const int8_t sideIndex, Record* record)
        {
            if (record->getType() != RecordType::ApplicationData)
            {
                return;
            }

            auto pt = record->getPlaintext();
            EXPECT_EQ(mitmClient.writeApplicationData(sideIndex, pt), pt.size());
            relayedUp = true;
        });

    EXPECT_TRUE(relayedUp);

    size_t written = mitmClient.writeRecords(clientBuffer);
    ASSERT_GT(written, 0u);

    size_t outSize = clientBuffer.size();
    ASSERT_EQ(Want::Nothing, server.decrypt(clientBuffer.data(), written, clientBuffer.data(), &outSize, ec));
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_EQ(outSize, payload.size());
    EXPECT_EQ(std::memcmp(payload.data(), clientBuffer.data(), payload.size()), 0);

    // Server -> client application data: the real server sends it, the MITM pair
    // decrypts it on the mitmClient side and re-encrypts it via mitmServer.
    serverBufferSize = serverBuffer.size();
    ASSERT_EQ(Want::Nothing, server.encrypt(payload.data(), payload.size(), serverBuffer.data(), &serverBufferSize, ec));
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_GT(serverBufferSize, 0u);

    ASSERT_EQ(serverBufferSize, mitmClient.readRecords({serverBuffer.data(), serverBufferSize}));

    bool relayedDown = false;
    mitmClient.processPendingRecords(
        1,
        [&mitmServer, &relayedDown](const int8_t sideIndex, Record* record)
        {
            if (record->getType() != RecordType::ApplicationData)
            {
                return;
            }

            auto pt = record->getPlaintext();
            EXPECT_EQ(mitmServer.writeApplicationData(sideIndex, pt), pt.size());
            relayedDown = true;
        });

    EXPECT_TRUE(relayedDown);

    written = mitmServer.writeRecords(serverBuffer);
    ASSERT_GT(written, 0u);

    outSize = serverBuffer.size();
    ASSERT_EQ(Want::Nothing, client.decrypt(serverBuffer.data(), written, serverBuffer.data(), &outSize, ec));
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_EQ(outSize, payload.size());
    EXPECT_EQ(std::memcmp(payload.data(), serverBuffer.data(), payload.size()), 0);

    // Server -> client close_notify alert decrypted and parsed by the custom stack.
    size_t alertSize = serverBuffer.size();
    ASSERT_EQ(Want::Nothing, server.closeNotify(serverBuffer.data(), &alertSize, ec));
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_GT(alertSize, 0u);

    ASSERT_EQ(alertSize, mitmClient.readRecords({serverBuffer.data(), alertSize}));

    bool alertSeen = false;
    mitmClient.processPendingRecords(
        1,
        [&alertSeen](const int8_t, Record* record)
        {
            if (record->getType() != RecordType::Alert)
            {
                return;
            }

            const Alert alert = record->deserializeAlert();
            EXPECT_TRUE(alert.isValid());
            EXPECT_FALSE(alert.isFatal());
            EXPECT_EQ(alert.description(), Alert::CloseNotify);
            alertSeen = true;
        });

    EXPECT_TRUE(alertSeen);

    const Alert& peerAlert = mitmClient.getPeerAlert();
    EXPECT_TRUE(peerAlert.isValid());
    EXPECT_FALSE(peerAlert.isFatal());
    EXPECT_EQ(peerAlert.description(), Alert::CloseNotify);

    // Client -> server fatal alert accepted by the OpenSSL server.
    ASSERT_TRUE(mitmClient.writeAlert(0, Alert(Alert::UnexpectedMessage, true)));

    written = mitmClient.writeRecords(clientBuffer);
    ASSERT_GT(written, 0u);

    outSize = clientBuffer.size();
    server.decrypt(clientBuffer.data(), written, clientBuffer.data(), &outSize, ec);
    EXPECT_EQ(server.getAlert().description(), Alert::UnexpectedMessage);
    EXPECT_TRUE(server.getAlert().isFatal());
}

// Regression test for the zero-copy relay path: application data, alerts and
// CCS are re-encrypted into the SAME record the source session decrypted
// (retain + queue), instead of acquiring a second record from the pool.
// Verifies plaintext equivalence and that the pool accounting stays balanced
// across relay, flush and teardown.
TEST_P(TLSMitmTest, RelayApplicationDataReusesRecords)
{
    std::error_code ec;

    size_t clientBufferSize{::kDefaultBufferSize};
    size_t serverBufferSize{::kDefaultBufferSize};

    std::vector<uint8_t> clientBuffer(clientBufferSize);
    std::vector<uint8_t> serverBuffer(serverBufferSize);

    StateMachine client(clientSettings_);
    StateMachine server(serverSettings_);

    serverBufferSize = 0;

    RecordPool recordPool(64);

    Session mitmClient(recordPool);
    Session mitmServer(recordPool);

    mitmServer.setServerKey(AsymmKey::shallowCopy(mitmKey_));
    mitmServer.setCertificate(1, Cert::shallowCopy(mitmCert_));

    do
    {
        clientBufferSize = clientBuffer.size();
        ASSERT_EQ(Want::Nothing,
                  client.handshake(serverBuffer.data(), serverBufferSize, clientBuffer.data(), &clientBufferSize, ec));
        ASSERT_FALSE(ec) << ec.message();

        ASSERT_EQ(clientBufferSize, mitmServer.readRecords({clientBuffer.data(), clientBufferSize}));

        mitmServer.processPendingRecords(
            0,
            [&mitmClient, &mitmServer](const int8_t sideIndex, Record* record)
            {
                if (record->getType() == RecordType::Handshake)
                {
                    switch (record->getHandshakeType())
                    {
                    case HandshakeType::ClientHelloCode:
                    {
                        std::array<ProtocolVersion, 5> versionsBuf;
                        auto policy = ClientHelloPolicy::make(mitmServer, versionsBuf);
                        mitmClient.constructClientHello(policy);
                        break;
                    }
                    case HandshakeType::ClientKeyExchangeCode:
                        mitmClient.constructClientKeyExchange(sideIndex);
                        break;
                    case HandshakeType::FinishedCode:
                        mitmClient.constructFinished(sideIndex);
                        break;
                    default:
                        break;
                    }
                }
                else if (record->getType() == RecordType::ChangeCipherSpec)
                {
                    // Reuse the source record, exactly as the proxy does.
                    record->serializeChangeCipherSpec(mitmClient.getRecordVersion());
                    record->retain();
                    EXPECT_TRUE(mitmClient.addOutgoingRecord(sideIndex, record));
                }
            });

        clientBufferSize = mitmClient.writeRecords(clientBuffer);

        serverBufferSize = serverBuffer.size();
        ASSERT_EQ(Want::Nothing,
                  server.handshake(clientBuffer.data(), clientBufferSize, serverBuffer.data(), &serverBufferSize, ec));
        ASSERT_FALSE(ec) << ec.message();

        ASSERT_EQ(serverBufferSize, mitmClient.readRecords({serverBuffer.data(), serverBufferSize}));
        mitmClient.processPendingRecords(
            1,
            [&mitmClient, &mitmServer](const int8_t sideIndex, Record* record)
            {
                if (record->getType() == RecordType::Handshake)
                {
                    switch (record->getHandshakeType())
                    {
                    case HandshakeType::ServerHelloCode:
                    {
                        ServerHello serverHello = record->getHandshake<ServerHello>();

                        if (serverHello.isHelloRetryRequest)
                        {
                            // Keep the server-side transcript in sync with the real
                            // client (RFC 8446 4.4.1) and forward the HelloRetryRequest
                            // unchanged.
                            // Received records carry their bytes in the ciphertext
                            // view, not in getPlaintextOffset().
                            const nonstd::span<const uint8_t> hrrBytes = record->isPlaintext()
                                ? nonstd::span<const uint8_t>(record->getPlaintextOffset())
                                : record->getCiphertext();
                            mitmServer.processHelloRetryRequest(serverHello, hrrBytes);

                            record->serializeHandshake(HandshakeMessage(std::move(serverHello)), sideIndex, mitmServer);
                            record->retain();
                            mitmServer.addOutgoingRecord(sideIndex, record);
                            break;
                        }

                        auto policy = ServerHelloPolicy::make(serverHello, mitmClient);
                        mitmServer.constructServerHello(policy);
                        break;
                    }
                    case HandshakeType::EncryptedExtensionsCode:
                    {
                        // Reuse the source record, exactly as the proxy does.
                        EncryptedExtensions encryptedExtensions = record->getHandshake<EncryptedExtensions>();
                        mitmServer.processEncryptedExtensions(encryptedExtensions);
                        record->serializeHandshake(
                            HandshakeMessage(std::move(encryptedExtensions)), sideIndex, mitmServer);
                        record->retain();
                        EXPECT_TRUE(mitmServer.addOutgoingRecord(sideIndex, record));
                        break;
                    }
                    case HandshakeType::CertificateCode:
                        mitmServer.constructCertificate(sideIndex);
                        break;
                    case HandshakeType::CertificateVerifyCode:
                        mitmServer.constructCertificateVerify(sideIndex);
                        break;
                    case HandshakeType::ServerKeyExchangeCode:
                        mitmServer.constructServerKeyExchange(sideIndex);
                        break;
                    case HandshakeType::ServerHelloDoneCode:
                        mitmServer.constructServerHelloDone(sideIndex);
                        break;
                    case HandshakeType::FinishedCode:
                        mitmServer.constructFinished(sideIndex);
                        break;
                    default:
                        break;
                    }
                }
                else if (record->getType() == RecordType::ChangeCipherSpec)
                {
                    record->serializeChangeCipherSpec(mitmServer.getRecordVersion());
                    record->retain();
                    EXPECT_TRUE(mitmServer.addOutgoingRecord(sideIndex, record));
                }
            });

        serverBufferSize = mitmServer.writeRecords(serverBuffer);

    } while (!client.afterHandshake());

    ASSERT_TRUE(server.afterHandshake());

    // After the handshake every pool record must be back: retained records
    // are released by the destination session's flush.
    const size_t baseline = recordPool.available();
    EXPECT_EQ(baseline, recordPool.size());

    // Client -> server application data relayed through the retained record.
    std::vector<uint8_t> payload(1024);
    Rand::generate(payload);

    clientBufferSize = clientBuffer.size();
    ASSERT_EQ(Want::Nothing,
              client.encrypt(payload.data(), payload.size(), clientBuffer.data(), &clientBufferSize, ec));
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_GT(clientBufferSize, 0u);

    ASSERT_EQ(clientBufferSize, mitmServer.readRecords({clientBuffer.data(), clientBufferSize}));

    bool relayedUp = false;
    mitmServer.processPendingRecords(
        0,
        [&mitmClient, &recordPool, baseline, &relayedUp](const int8_t sideIndex, Record* record)
        {
            if (record->getType() != RecordType::ApplicationData)
                return;

            mitmClient.relayApplicationData(*record, sideIndex);
            EXPECT_TRUE(record->isRetained());
            // The record is still outside the pool (acquired by readRecords,
            // kept out by retain() instead of being released after the handler).
            EXPECT_EQ(recordPool.available(), baseline - 1);
            relayedUp = true;
        });

    EXPECT_TRUE(relayedUp);
    EXPECT_EQ(recordPool.available(), baseline - 1);

    size_t written = mitmClient.writeRecords(clientBuffer);
    ASSERT_GT(written, 0u);
    // Flushing returned the retained record to the pool.
    EXPECT_EQ(recordPool.available(), baseline);

    size_t outSize = clientBuffer.size();
    ASSERT_EQ(Want::Nothing, server.decrypt(clientBuffer.data(), written, clientBuffer.data(), &outSize, ec));
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_EQ(outSize, payload.size());
    EXPECT_EQ(std::memcmp(payload.data(), clientBuffer.data(), payload.size()), 0);

    // Server -> client application data relayed the same way.
    serverBufferSize = serverBuffer.size();
    ASSERT_EQ(Want::Nothing,
              server.encrypt(payload.data(), payload.size(), serverBuffer.data(), &serverBufferSize, ec));
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_GT(serverBufferSize, 0u);

    ASSERT_EQ(serverBufferSize, mitmClient.readRecords({serverBuffer.data(), serverBufferSize}));

    bool relayedDown = false;
    mitmClient.processPendingRecords(
        1,
        [&mitmServer, &recordPool, baseline, &relayedDown](const int8_t sideIndex, Record* record)
        {
            if (record->getType() != RecordType::ApplicationData)
                return;

            mitmServer.relayApplicationData(*record, sideIndex);
            EXPECT_TRUE(record->isRetained());
            relayedDown = true;
        });

    EXPECT_TRUE(relayedDown);
    EXPECT_EQ(recordPool.available(), baseline - 1);

    written = mitmServer.writeRecords(serverBuffer);
    ASSERT_GT(written, 0u);
    EXPECT_EQ(recordPool.available(), baseline);

    outSize = serverBuffer.size();
    ASSERT_EQ(Want::Nothing, client.decrypt(serverBuffer.data(), written, serverBuffer.data(), &outSize, ec));
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_EQ(outSize, payload.size());
    EXPECT_EQ(std::memcmp(payload.data(), serverBuffer.data(), payload.size()), 0);

    // Server -> client close_notify mirrored into the same record.
    size_t alertSize = serverBuffer.size();
    ASSERT_EQ(Want::Nothing, server.closeNotify(serverBuffer.data(), &alertSize, ec));
    ASSERT_FALSE(ec) << ec.message();
    ASSERT_GT(alertSize, 0u);

    ASSERT_EQ(alertSize, mitmClient.readRecords({serverBuffer.data(), alertSize}));

    bool alertRelayed = false;
    mitmClient.processPendingRecords(
        1,
        [&mitmServer, &recordPool, baseline, &alertRelayed](const int8_t sideIndex, Record* record)
        {
            if (record->getType() != RecordType::Alert)
                return;

            const Alert alert = record->deserializeAlert();
            EXPECT_TRUE(alert.isValid());

            record->serializeAlert(alert, sideIndex, mitmServer);
            record->retain();
            EXPECT_TRUE(mitmServer.addOutgoingRecord(sideIndex, record));
            alertRelayed = true;
        });

    EXPECT_TRUE(alertRelayed);
    EXPECT_EQ(recordPool.available(), baseline - 1);

    written = mitmServer.writeRecords(serverBuffer);
    ASSERT_GT(written, 0u);
    EXPECT_EQ(recordPool.available(), baseline);

    outSize = serverBuffer.size();
    client.decrypt(serverBuffer.data(), written, serverBuffer.data(), &outSize, ec);
    EXPECT_EQ(client.getAlert().description(), Alert::CloseNotify);
    EXPECT_FALSE(client.getAlert().isFatal());
}

// clang-format off
static std::vector<TLSMitmTestParam> gTestParams = {
    {
        {
            ConfigBuilder::Command{"MinProtocol", "TLSv1.1"},
            ConfigBuilder::Command{"MaxProtocol", "TLSv1.1"},
            ConfigBuilder::Command{"CipherString", "ECDHE-RSA-AES256-SHA@SECLEVEL=0"},
        },
        {
            ConfigBuilder::Command{"MinProtocol", "TLSv1.1"},
            ConfigBuilder::Command{"MaxProtocol", "TLSv1.1"}
        },
        {
            false
        }
    },
    
    {
        {
            ConfigBuilder::Command{"MinProtocol", "TLSv1.2"},
            ConfigBuilder::Command{"MaxProtocol", "TLSv1.2"},
            ConfigBuilder::Command{"CipherString", "AES128-GCM-SHA256"},
        },
        {
            ConfigBuilder::Command{"MinProtocol", "TLSv1.2"},
            ConfigBuilder::Command{"MaxProtocol", "TLSv1.2"}
        },
        {
            false
        }
    },

    {
        {
            ConfigBuilder::Command{"MinProtocol", "TLSv1.3"},
            ConfigBuilder::Command{"MaxProtocol", "TLSv1.3"}
        }, 
        {
            ConfigBuilder::Command{"MinProtocol", "TLSv1.3"},
            ConfigBuilder::Command{"MaxProtocol", "TLSv1.3"},
            // OpenSSL >= 3.2 prefers X25519MLKEM768, which snet does not
            // implement; pin the server to a group the MITM can mirror.
            ConfigBuilder::Command{"Curves", "X25519"}
        },
        {
            true
        }
    },

    // The server only supports P-384 while the real client offers it in
    // supported_groups without a key_share entry for it, so the server must
    // answer mitmClient's first ClientHello with a HelloRetryRequest.
    {
        {
            ConfigBuilder::Command{"MinProtocol", "TLSv1.3"},
            ConfigBuilder::Command{"MaxProtocol", "TLSv1.3"}
        },
        {
            ConfigBuilder::Command{"MinProtocol", "TLSv1.3"},
            ConfigBuilder::Command{"MaxProtocol", "TLSv1.3"},
            ConfigBuilder::Command{"Curves", "P-384"}
        },
        {
            false
        },
        true
    },

    // Both peers are restricted to a single DHE suite, so the TLS 1.2
    // handshake must carry explicit DH parameters in ServerKeyExchange.
    {
        {
            ConfigBuilder::Command{"MinProtocol", "TLSv1.2"},
            ConfigBuilder::Command{"MaxProtocol", "TLSv1.2"},
            ConfigBuilder::Command{"CipherString", "DHE-RSA-AES256-GCM-SHA384"}
        },
        {
            ConfigBuilder::Command{"MinProtocol", "TLSv1.2"},
            ConfigBuilder::Command{"MaxProtocol", "TLSv1.2"},
            ConfigBuilder::Command{"CipherString", "DHE-RSA-AES256-GCM-SHA384"}
        },
        {
            false
        },
        false,
        true
    },
};

// clang-format on

INSTANTIATE_TEST_SUITE_P(TLSMitmTests, TLSMitmTest, testing::ValuesIn(gTestParams));