#include <algorithm>
#include <cassert>
#include <limits>
#include <memory>
#include <utility>

#include <casket/utils/exception.hpp>
#include <casket/utils/hexlify.hpp>
#include <casket/utils/string.hpp>

#include <snet/utils/print_hex.hpp>
#include <snet/utils/decode_error.hpp>

#include <snet/crypto/asymm_key.hpp>
#include <snet/crypto/exception.hpp>
#include <snet/crypto/cert.hpp>
#include <snet/crypto/cert_verifier.hpp>
#include <snet/crypto/cipher_traits.hpp>
#include <snet/crypto/hash_traits.hpp>
#include <snet/crypto/hmac_traits.hpp>
#include <snet/crypto/signature.hpp>
#include <snet/crypto/crypto_manager.hpp>
#include <snet/crypto/secure_array.hpp>
#include <snet/crypto/prf.hpp>
#include <snet/crypto/rsa_asymm_key.hpp>
#include <snet/crypto/rand.hpp>

#include <snet/tls/session.hpp>
#include <snet/tls/record_layer.hpp>
#include <snet/tls/cipher_suite_manager.hpp>
#include <snet/tls/policy/client_hello_policy.hpp>
#include <snet/tls/signature_hash.hpp>

#include <snet/tls/record_printer.hpp>

using namespace snet::crypto;
using namespace snet::utils;

inline std::string Colorize(nonstd::string_view text)
{
    return casket::format("[{}]", text);
}

namespace snet::tls
{

Session::Session(RecordPool& recordPool)
    : recordPool_(recordPool)
    , pendingRecords_(64)
    , outgoingRecords_(64)
    , hashCtx_(HashTraits::createContext())
    , hmacCtx_(HmacTraits::createContext())
    , clientCipherCtx_(CipherTraits::createContext())
    , serverCipherCtx_(CipherTraits::createContext())
{
}

void Session::reset() noexcept
{
    recordLayer_.reset();
    handshakeBuffer_.clear();

    hmacHashAlg_ = nullptr;
    cipherAlg_ = nullptr;

    flags_.clearAll();

    CipherTraits::resetContext(clientCipherCtx_);
    CipherTraits::resetContext(serverCipherCtx_);
    HashTraits::resetContext(hashCtx_);
}

bool Session::getCipherState(const std::int8_t sideIndex) const noexcept
{
    return flags_.test(sideIndex == 0 ? SessionBit::ClientCipherActive : SessionBit::ServerCipherActive);
}

bool Session::canDecrypt(const std::int8_t sideIndex) const noexcept
{
    return flags_.test(sideIndex == 0 ? SessionBit::ClientCanDecrypt : SessionBit::ServerCanDecrypt);
}

size_t Session::readRecords(nonstd::span<const uint8_t> input)
{
    if (input.empty())
        return 0;

    size_t processedLength = 0;

    while (processedLength < input.size())
    {
        if (!readingRecord_)
        {
            if (input.size() - processedLength < TLS_HEADER_SIZE)
                break;

            readingRecord_ = recordPool_.acquire();
            if (!readingRecord_)
                return processedLength;

            try
            {
                readingRecord_->deserializeHeader(input.subspan(processedLength, TLS_HEADER_SIZE));
                processedLength += TLS_HEADER_SIZE;
            }
            catch (const std::exception& e)
            {
                std::cerr << "Failed to parse TLS header: " << e.what() << std::endl;
                recordPool_.release(std::exchange(readingRecord_, nullptr));
                throw;
            }
        }

        const size_t payloadProcessed = readingRecord_->initCiphertext(input.subspan(processedLength));
        processedLength += payloadProcessed;

        if (readingRecord_->isFullyAssembled())
        {
            if (!pendingRecords_.tryPush(readingRecord_))
            {
                // pendingRecords_ overflow: caller is not draining incoming
                // records between readRecords() calls. Silent drop or rollback
                // would corrupt the record stream (rollback re-parses payload
                // bytes as a new header on retry; drop loses TLS data).
                // Abort loudly.
                recordPool_.release(std::exchange(readingRecord_, nullptr));
                casket::ThrowIfTrue(false,
                                    "pendingRecords_ overflow ({} slots): caller must drain "
                                    "pending records between readRecords() calls",
                                    pendingRecords_.capacity());
            }
            readingRecord_ = nullptr;
        }
    }

    return processedLength;
}

size_t Session::writeRecords(nonstd::span<uint8_t> output)
{
    size_t written = 0;

    while (!outgoingRecords_.empty() && written < output.size())
    {
        Record* record = outgoingRecords_.front();

        auto data = record->isPlaintext() ? record->getPlaintext() : record->getCiphertext();

        const size_t totalNeeded = TLS_HEADER_SIZE + data.size();
        if (output.size() - written < totalNeeded)
        {
            break;
        }

        outgoingRecords_.pop();
        const size_t headerSize = record->serializeHeader(output.subspan(written, TLS_HEADER_SIZE));
        std::copy(data.begin(), data.end(), output.begin() + written + headerSize);
        written += headerSize + data.size();
        recordPool_.release(record);
    }

    return written;
}

void Session::preprocessRecord(const std::int8_t sideIndex, Record* record)
{
    nonstd::span<const uint8_t> data;

    if (canDecrypt(sideIndex) && record->getType() != RecordType::ChangeCipherSpec)
    {
        decrypt(sideIndex, record);
        data = record->getPlaintext();
    }
    else
    {
        data = record->getCiphertext();
    }

    if (record->getType() == RecordType::ChangeCipherSpec)
    {
        casket::ThrowIfFalse(data.size() == 1 && data[0] == 0x01, "Malformed Change Cipher Spec message");
    }
    else if (record->getType() == RecordType::Alert)
    {
        if (getCipherState(sideIndex) && !canDecrypt(sideIndex))
        {
            return;
        }

        casket::ThrowIfTrue(data.size() != 2, "wrong length for alert message: {}", data.size());
        if (data[0] == 1 || data[0] == 2)
        {
            peerAlert_ = Alert(data);
        }
    }
    else if (record->getType() == RecordType::Handshake)
    {
        if (getCipherState(sideIndex) && !canDecrypt(sideIndex))
        {
            return;
        }

        auto ec = record->deserializeHandshake(data, metaInfo_);
        casket::ThrowIfTrue(ec != make_error_code(DecodeError::None), "Malformed handshake message");

        switch (record->getHandshakeType())
        {
        case HandshakeType::ClientHelloCode:
        {
            casket::ThrowIfFalse(sideIndex == 0, "Incorrect side index");
            processClientHello(record->getHandshake<ClientHello>());
            break;
        }
        case HandshakeType::ServerHelloCode:
        {
            casket::ThrowIfFalse(sideIndex == 1, "Incorrect side index");
            auto serverHello = record->getHandshake<ServerHello>();
            if (serverHello.isHelloRetryRequest)
            {
                // Use the same span the transcript post-processing would:
                // received records carry their bytes in the ciphertext view.
                processHelloRetryRequest(serverHello, data);
            }
            else
            {
                processServerHello(serverHello);
            }
            break;
        }
        case HandshakeType::EncryptedExtensionsCode:
        {
            casket::ThrowIfTrue(sideIndex != 1, "Incorrect side index");
            processEncryptedExtensions(record->getHandshake<EncryptedExtensions>());
            break;
        }
        case HandshakeType::ServerHelloDoneCode:
        {
            casket::ThrowIfTrue(sideIndex != 1, "Incorrect side index");
            break;
        }
        case HandshakeType::ServerKeyExchangeCode:
        {
            casket::ThrowIfFalse(sideIndex == 1, "Incorrect side index");
            processServerKeyExchange(record->getHandshake<ServerKeyExchange>());
            break;
        }
        case HandshakeType::ClientKeyExchangeCode:
        {
            casket::ThrowIfFalse(sideIndex == 0, "Incorrect side index");
            processClientKeyExchange(record->getHandshake<ClientKeyExchange>());
            break;
        }
        case HandshakeType::CertificateCode:
        {
            processCertificate(sideIndex, record->getHandshake<Certificate>());
            break;
        }
        case HandshakeType::CertificateRequestCode:
        {
            processCertificateRequest(sideIndex, record->getHandshake<CertificateRequest>());
            break;
        }
        case HandshakeType::CertificateVerifyCode:
        {
            processCertificateVerify(sideIndex, record->getHandshake<CertificateVerify>());
            break;
        }
        case HandshakeType::FinishedCode:
        {
            processFinished(sideIndex, record->getHandshake<Finished>());
            break;
        }
        case HandshakeType::NewSessionTicketCode:
        {
            casket::ThrowIfTrue(sideIndex != 1, "Incorrect side index");
            processNewSessionTicket(record->getHandshake<NewSessionTicket>());
            break;
        }
        case HandshakeType::KeyUpdateCode:
        {
            processKeyUpdate(sideIndex, record->getHandshake<KeyUpdate>());
            break;
        }
        case HandshakeType::HelloRequestCode:
        case HandshakeType::HelloVerifyRequestCode:
        case HandshakeType::EndOfEarlyDataCode:
        case HandshakeType::HelloRetryRequestCode:
        case HandshakeType::HandshakeCCSCode:
        default:
            /* Not implemented */
            break;
        }
    }
}

void Session::appendTranscript(nonstd::span<const uint8_t> data)
{
    if (handshakeBuffer_.capacity() == 0)
    {
        handshakeBuffer_.reserve(MAX_PLAINTEXT_SIZE);
    }
    handshakeBuffer_.insert(handshakeBuffer_.end(), data.begin(), data.end());
}

void Session::postprocessRecord(const std::int8_t sideIndex, Record* record)
{
    if (record->getType() != RecordType::Handshake)
    {
        return;
    }

    nonstd::span<const uint8_t> data;

    if (record->isPlaintext())
    {
        data = record->getPlaintextOffset();
    }
    else
    {
        data = record->getCiphertext();
    }

    switch (record->getHandshakeType())
    {
    case HandshakeType::ServerHelloCode:
    {
        if (helloRetryRequest_)
        {
            // HelloRetryRequest: processHelloRetryRequest() already restarted
            // the transcript and appended the message there.
            break;
        }
        [[fallthrough]];
    }
    case HandshakeType::ClientHelloCode:
    case HandshakeType::EncryptedExtensionsCode:
    case HandshakeType::ServerHelloDoneCode:
    case HandshakeType::ServerKeyExchangeCode:
    case HandshakeType::ClientKeyExchangeCode:
    case HandshakeType::CertificateCode:
    case HandshakeType::CertificateRequestCode:
    case HandshakeType::CertificateVerifyCode:
    {
        appendTranscript(data);
        break;
    }
    case HandshakeType::FinishedCode:
    {
        if (metaInfo_.version == ProtocolVersion::TLSv1_3 || sideIndex == 0)
        {
            appendTranscript(data);
        }
        break;
    }
    case HandshakeType::NewSessionTicketCode:
    {
        if (metaInfo_.version < ProtocolVersion::TLSv1_3)
        {
            // RFC 5077: 3.3 (must be included in transcript hash)
            appendTranscript(data);
        }
        break;
    }
    default:
        break;
    }
}

void Session::keySchedule(const int8_t sideIndex, bool encrypt, RecordType recordType, HandshakeType handshakeType)
{
    if (getVersion() < ProtocolVersion::TLSv1_3)
    {
        if (recordType == RecordType::ChangeCipherSpec)
        {
            if (!flags_.test(SessionBit::Monitor))
            {
                generateMasterSecret();
                generateKeyMaterial(sideIndex, encrypt);
            }

            flags_.set(sideIndex == 0 ? SessionBit::ClientCipherActive : SessionBit::ServerCipherActive);
        }
    }
    else
    {
        if (recordType == RecordType::Handshake)
        {
            if (handshakeType == HandshakeType::ServerHelloCode && !helloRetryRequest_)
            {
                if (!flags_.test(SessionBit::Monitor))
                {
                    generateHandshakeTrafficSecrets();
                    generateHandshakeKeyAndIv(encrypt);
                }
            }
            else if (handshakeType == HandshakeType::FinishedCode)
            {
                if (!flags_.test(SessionBit::Monitor))
                {
                    generateTLSv13MasterSecret();
                    generateApplicationTrafficSecrets();
                    generateApplicationKeyAndIv(sideIndex, encrypt);
                }

                flags_.set(sideIndex == 0 ? SessionBit::ClientCipherActive : SessionBit::ServerCipherActive);
            }
        }
    }
}

void Session::encrypt(const int8_t sideIndex, Record* record)
{
    if (sideIndex == 0)
    {
        recordLayer_.encrypt(clientCipherCtx_,
                             hmacCtx_,
                             hashCtx_,
                             hmacHashAlg_,
                             record,
                             seqnum_.getClientSequence(),
                             keyInfo_.clientMacKey,
                             keyInfo_.clientIV);
        seqnum_.acceptClientSequence();
    }
    else
    {
        recordLayer_.encrypt(serverCipherCtx_,
                             hmacCtx_,
                             hashCtx_,
                             hmacHashAlg_,
                             record,
                             seqnum_.getServerSequence(),
                             keyInfo_.serverMacKey,
                             keyInfo_.serverIV);
        seqnum_.acceptServerSequence();
    }
}

void Session::decrypt(const int8_t sideIndex, Record* record)
{
    if (sideIndex == 0)
    {
        recordLayer_.decrypt(clientCipherCtx_,
                             hmacCtx_,
                             hashCtx_,
                             hmacHashAlg_,
                             record,
                             seqnum_.getClientSequence(),
                             keyInfo_.clientMacKey,
                             keyInfo_.clientIV);
        seqnum_.acceptClientSequence();
    }
    else
    {
        recordLayer_.decrypt(serverCipherCtx_,
                             hmacCtx_,
                             hashCtx_,
                             hmacHashAlg_,
                             record,
                             seqnum_.getServerSequence(),
                             keyInfo_.serverMacKey,
                             keyInfo_.serverIV);
        seqnum_.acceptServerSequence();
    }
}

void Session::generateHandshakeSecret(Key* publicKey, Key* privateKey)
{
    std::array<uint8_t, MAX_DERIVED_SECRET_SIZE> ecdheBuffer;
    const size_t ecdheLength = GroupParams::deriveSecret(privateKey, publicKey, true, ecdheBuffer);
    const nonstd::span<const uint8_t> ecdheSecret(ecdheBuffer.data(), ecdheLength);

    /// RFC 8446. Section 7.1.

    /// Generation of early_secret.
    keyInfo_.earlySecret.resize(HashTraits::getSize(handshakeHashAlg_));
    GenerateSecret(handshakeHashAlg_, {}, {}, keyInfo_.earlySecret);

    /// Generation of handshake_secret.
    keyInfo_.handshakeSecret.resize(HashTraits::getSize(handshakeHashAlg_));
    GenerateSecret(handshakeHashAlg_, keyInfo_.earlySecret, ecdheSecret, keyInfo_.handshakeSecret);
}

void Session::generateHandshakeTrafficSecrets()
{
    if (!keyInfo_.handshakeSecret.empty())
    {
        std::array<uint8_t, EVP_MAX_MD_SIZE> buffer;
        auto transcriptHash = getTranscriptHash(buffer);

        keyInfo_.clientHndTrafficSecret.resize(HashTraits::getSize(handshakeHashAlg_));
        keyInfo_.serverHndTrafficSecret.resize(HashTraits::getSize(handshakeHashAlg_));

        DeriveClientHsTraffic(
            handshakeHashAlg_, keyInfo_.handshakeSecret, transcriptHash, keyInfo_.clientHndTrafficSecret);
        DeriveServerHsTraffic(
            handshakeHashAlg_, keyInfo_.handshakeSecret, transcriptHash, keyInfo_.serverHndTrafficSecret);
    }
}

void Session::generateMasterSecret()
{
    /// If not setted
    if (keyInfo_.masterSecret.empty())
    {
        ThrowIfTrue(PMS_.empty(), "Premaster secret not setted");
        keyInfo_.masterSecret.resize(TLS_MASTER_SECRET_SIZE);

        if (flags_.test(SessionBit::UseExtendedMasterSecret))
        {
            std::array<uint8_t, EVP_MAX_MD_SIZE> buffer;
            auto transcriptHash = getTranscriptHash(buffer);
            PRF(PMS_, "extended master secret", transcriptHash, {}, keyInfo_.masterSecret);
        }
        else
        {
            PRF(PMS_, "master secret", clientRandom_, serverRandom_, keyInfo_.masterSecret);
        }
    }
}

void Session::generateTLSv13MasterSecret()
{
    /// master_secret is derived from the handshake secret once, at the server Finished.
    if (!keyInfo_.handshakeSecret.empty() && keyInfo_.masterSecret.empty())
    {
        /// Generation of master_secret.
        keyInfo_.masterSecret.resize(HashTraits::getSize(handshakeHashAlg_));
        GenerateSecret(handshakeHashAlg_, keyInfo_.handshakeSecret, {}, keyInfo_.masterSecret);
    }
}

void Session::generateApplicationTrafficSecrets()
{
    /// Application traffic secrets are derived once, over the transcript up to the server Finished.
    /// Recomputing them at the client Finished would use a longer transcript and produce wrong keys.
    if (!keyInfo_.masterSecret.empty() && keyInfo_.clientAppTrafficSecret.empty())
    {
        std::array<uint8_t, EVP_MAX_MD_SIZE> buffer;
        auto transcriptHash = getTranscriptHash(buffer);

        keyInfo_.clientAppTrafficSecret.resize(HashTraits::getSize(handshakeHashAlg_));
        keyInfo_.serverAppTrafficSecret.resize(HashTraits::getSize(handshakeHashAlg_));

        DeriveClientApTraffic(
            handshakeHashAlg_, keyInfo_.masterSecret, transcriptHash, keyInfo_.clientAppTrafficSecret);
        DeriveServerApTraffic(
            handshakeHashAlg_, keyInfo_.masterSecret, transcriptHash, keyInfo_.serverAppTrafficSecret);
    }
}

void Session::generateKeyMaterial(const int8_t sideIndex, bool encrypt)
{
    if (!keyInfo_.isValid(ProtocolVersion::TLSv1_2))
    {
        return;
    }

    if (flags_.test(SessionBit::DebugKeys))
    {
        utils::printHex(std::cout, keyInfo_.masterSecret, Colorize("MasterSecret"));
    }

    if (!cipherAlg_)
    {
        /// NULL cipher algorithm in cipher suite
        return;
    }

    size_t keySize = CipherTraits::getKeyLength(cipherAlg_);
    size_t ivSize = CipherTraits::getIVLengthWithinKeyBlock(cipherAlg_);

    if (CipherTraits::isAEAD(cipherAlg_))
    {
        crypto::SecureArray<uint8_t, (TLS_MAX_KEY_LENGTH + TLS_MAX_IV_LENGTH) * 2> keyBlockBuffer;
        size_t keyBlockSize = (keySize + ivSize) * 2;

        auto keyBlock = nonstd::span(keyBlockBuffer.data(), keyBlockSize);

        PRF(keyInfo_.masterSecret, "key expansion", serverRandom_, clientRandom_, keyBlock);

        utils::DataReader reader(keyBlock);

        keyInfo_.clientEncKey.assign(reader.get_span_fixed(keySize));
        keyInfo_.serverEncKey.assign(reader.get_span_fixed(keySize));
        keyInfo_.clientIV.assign(reader.get_span_fixed(ivSize));
        keyInfo_.serverIV.assign(reader.get_span_fixed(ivSize));

        reader.assert_done();

        if (flags_.test(SessionBit::DebugKeys))
        {
            utils::printHex(std::cout, keyInfo_.clientEncKey, Colorize("Client Write key"));
            utils::printHex(std::cout, keyInfo_.clientIV, Colorize("Client IV"));
            utils::printHex(std::cout, keyInfo_.serverEncKey, Colorize("Server Write key"));
            utils::printHex(std::cout, keyInfo_.serverIV, Colorize("Server IV"));
        }

        if (sideIndex == 0)
        {
            recordLayer_.doTLSv1AeadInit(
                clientCipherCtx_, cipherAlg_, keyInfo_.clientEncKey, keyInfo_.clientIV, encrypt);
            flags_.set(SessionBit::ClientCanDecrypt);
        }
        else
        {
            recordLayer_.doTLSv1AeadInit(
                serverCipherCtx_, cipherAlg_, keyInfo_.serverEncKey, keyInfo_.serverIV, encrypt);
            flags_.set(SessionBit::ServerCanDecrypt);
        }
    }
    else
    {
        auto macSize = HashTraits::getSize(hmacHashAlg_);

        crypto::SecureArray<uint8_t, (TLS_MAX_MAC_LENGTH + TLS_MAX_KEY_LENGTH + TLS_MAX_IV_LENGTH) * 2> keyBlockBuffer;
        size_t keyBlockSize = (macSize + keySize + ivSize) * 2;

        auto keyBlock = nonstd::span(keyBlockBuffer.data(), keyBlockSize);

        PRF(keyInfo_.masterSecret, "key expansion", serverRandom_, clientRandom_, keyBlock);

        utils::DataReader reader(keyBlock);

        keyInfo_.clientMacKey.assign(reader.get_span_fixed(macSize));
        keyInfo_.serverMacKey.assign(reader.get_span_fixed(macSize));
        keyInfo_.clientEncKey.assign(reader.get_span_fixed(keySize));
        keyInfo_.serverEncKey.assign(reader.get_span_fixed(keySize));
        keyInfo_.clientIV.assign(reader.get_span_fixed(ivSize));
        keyInfo_.serverIV.assign(reader.get_span_fixed(ivSize));

        reader.assert_done();

        if (flags_.test(SessionBit::DebugKeys))
        {
            utils::printHex(std::cout, keyInfo_.clientMacKey, Colorize("Client MAC key"));
            utils::printHex(std::cout, keyInfo_.clientEncKey, Colorize("Client Write key"));
            utils::printHex(std::cout, keyInfo_.clientIV, Colorize("Client IV"));
            utils::printHex(std::cout, keyInfo_.serverMacKey, Colorize("Server MAC key"));
            utils::printHex(std::cout, keyInfo_.serverEncKey, Colorize("Server Write key"));
            utils::printHex(std::cout, keyInfo_.serverIV, Colorize("Server IV"));
        }

        if (sideIndex == 0)
        {
            RecordLayer::init(clientCipherCtx_, cipherAlg_, keyInfo_.clientEncKey, keyInfo_.clientIV, encrypt);
            flags_.set(SessionBit::ClientCanDecrypt);
        }
        else
        {
            RecordLayer::init(serverCipherCtx_, cipherAlg_, keyInfo_.serverEncKey, keyInfo_.serverIV, encrypt);
            flags_.set(SessionBit::ServerCanDecrypt);
        }
    }
}

void Session::generateHandshakeKeyAndIv(bool encrypt)
{
    assert(!keyInfo_.clientHndTrafficSecret.empty());
    assert(!keyInfo_.serverHndTrafficSecret.empty());

    const auto digestName = HashTraits::getName(handshakeHashAlg_);

    crypto::DeriveKey(digestName, keyInfo_.clientHndTrafficSecret, keyInfo_.clientEncKey);
    crypto::DeriveKey(digestName, keyInfo_.serverHndTrafficSecret, keyInfo_.serverEncKey);

    crypto::DeriveIV(digestName, keyInfo_.clientHndTrafficSecret, keyInfo_.clientIV);
    crypto::DeriveIV(digestName, keyInfo_.serverHndTrafficSecret, keyInfo_.serverIV);

    if (flags_.test(SessionBit::DebugKeys))
    {
        utils::printHex(std::cout, keyInfo_.serverEncKey, Colorize("Server Handshake Write key"));
        utils::printHex(std::cout, keyInfo_.serverIV, Colorize("Server Handshake IV"));
        utils::printHex(std::cout, keyInfo_.clientEncKey, Colorize("Client Handshake Write key"));
        utils::printHex(std::cout, keyInfo_.clientIV, Colorize("Client Handshake IV"));
    }

    recordLayer_.doTLSv13AeadInit(clientCipherCtx_, cipherAlg_, keyInfo_.clientEncKey, encrypt);
    recordLayer_.doTLSv13AeadInit(serverCipherCtx_, cipherAlg_, keyInfo_.serverEncKey, encrypt);

    flags_.set(SessionBit::ClientCanDecrypt);
    flags_.set(SessionBit::ServerCanDecrypt);
}

void Session::generateApplicationKeyAndIv(const int8_t sideIndex, bool encrypt)
{
    if (sideIndex == 0)
    {
        assert(!keyInfo_.clientAppTrafficSecret.empty());
        const auto digestName = HashTraits::getName(handshakeHashAlg_);

        crypto::DeriveKey(digestName, keyInfo_.clientAppTrafficSecret, keyInfo_.clientEncKey);
        crypto::DeriveIV(digestName, keyInfo_.clientAppTrafficSecret, keyInfo_.clientIV);

        seqnum_.resetClientSequence();

        recordLayer_.doTLSv13AeadInit(clientCipherCtx_, cipherAlg_, keyInfo_.clientEncKey, encrypt);

        if (flags_.test(SessionBit::DebugKeys))
        {
            utils::printHex(std::cout, keyInfo_.clientEncKey, Colorize("Client Write key"));
            utils::printHex(std::cout, keyInfo_.clientIV, Colorize("Client IV"));
        }
    }
    else
    {
        assert(!keyInfo_.serverAppTrafficSecret.empty());
        const auto digestName = HashTraits::getName(handshakeHashAlg_);

        crypto::DeriveKey(digestName, keyInfo_.serverAppTrafficSecret, keyInfo_.serverEncKey);
        crypto::DeriveIV(digestName, keyInfo_.serverAppTrafficSecret, keyInfo_.serverIV);

        seqnum_.resetServerSequence();

        recordLayer_.doTLSv13AeadInit(serverCipherCtx_, cipherAlg_, keyInfo_.serverEncKey, encrypt);

        if (flags_.test(SessionBit::DebugKeys))
        {
            utils::printHex(std::cout, keyInfo_.serverEncKey, Colorize("Server Write key"));
            utils::printHex(std::cout, keyInfo_.serverIV, Colorize("Server IV"));
        }
    }
}

nonstd::string_view Session::getHashAlgorithm() const
{
    nonstd::string_view digest = HashTraits::getName(CipherSuiteGetHandshakeDigest(metaInfo_.cipherSuite));
    if (metaInfo_.version == ProtocolVersion::TLSv1_2 && digest == "MD5-SHA1")
    {
        return CipherSuiteGetHmacDigestName(metaInfo_.cipherSuite);
    }
    return digest;
}

void Session::PRF(nonstd::span<const uint8_t> secret, nonstd::string_view usage, nonstd::span<const uint8_t> rnd1,
                  nonstd::span<const uint8_t> rnd2, nonstd::span<uint8_t> out)
{
    casket::ThrowIfFalse(metaInfo_.version <= tls::ProtocolVersion::TLSv1_2, "Invalid TLS version");

    if (metaInfo_.version == tls::ProtocolVersion::SSLv3_0)
    {
        crypto::ssl3Prf(secret, rnd1, rnd2, out);
    }
    else
    {
        auto algorithm = getHashAlgorithm();
        crypto::tls1Prf(algorithm, secret, usage, rnd1, rnd2, out);
    }
}

const ProtocolVersion& Session::getVersion() const noexcept
{
    return metaInfo_.version;
}

void Session::setSecrets(const SecretNode* secrets)
{
    keyInfo_.masterSecret.assign(secrets->masterSecret);
    keyInfo_.clientEarlyTrafficSecret.assign(secrets->clientEarlyTrafficSecret);
    keyInfo_.clientHndTrafficSecret.assign(secrets->clientHndTrafficSecret);
    keyInfo_.clientAppTrafficSecret.assign(secrets->clientAppTrafficSecret);
    keyInfo_.serverHndTrafficSecret.assign(secrets->serverHndTrafficSecret);
    keyInfo_.serverAppTrafficSecret.assign(secrets->serverAppTrafficSecret);
}

void Session::setPremasterSecret(nonstd::span<const std::uint8_t> pms)
{
    PMS_.assign(pms.begin(), pms.end());
}

void Session::setServerKey(Key* key)
{
    serverKey_ = crypto::AsymmKey::shallowCopy(key);
}

void Session::setClientKey(Key* key)
{
    clientKey_ = crypto::AsymmKey::shallowCopy(key);
}

void Session::processClientHello(const ClientHello& clientHello)
{
    // An updated Client Hello completes the HelloRetryRequest exchange.
    helloRetryRequest_ = false;

    metaInfo_.version = clientHello.version;

    assert(clientHello.random.size() == TLS_RANDOM_SIZE);
    std::copy_n(clientHello.random.data(), TLS_RANDOM_SIZE, clientRandom_.data());

    // Keep an owned snapshot of the fields callers (MITM relay, probe) need
    // after the record backing clientHello is released.
    clientHelloVersion_ = clientHello.version;
    clientSuites_.clear();
    for (const auto suite : clientHello.suites)
        clientSuites_.push_back(suite);
    clientSessionIdLen_ = std::min(clientHello.sessionID.size(), clientSessionId_.size());
    std::copy_n(clientHello.sessionID.data(), clientSessionIdLen_, clientSessionId_.begin());

    if (metaInfo_.version != ProtocolVersion::SSLv3_0)
    {
        clientExtensions_.deserialize(Side::Client, clientHello.extensionsData, HandshakeType::ClientHelloCode);
    }
}

void Session::constructClientHello(const ClientHelloPolicy& policy)
{
    auto record = recordPool_.acquireScoped();
    casket::ThrowIfFalse(record.get() != nullptr, "record pool exhausted");

    // Version.
    const auto versions = policy.versions;
    casket::ThrowIfFalse(!versions.empty(), "no supported versions");

    const ProtocolVersion negotiated = versions.front();
    metaInfo_.version = negotiated;

    const ProtocolVersion legacyVersion =
        negotiated >= ProtocolVersion::TLSv1_3 ? ProtocolVersion::TLSv1_2 : negotiated;

    if (!helloRetryRequest_)
    {
        Rand::generate(clientRandom_);
    }
    // On HelloRetryRequest the updated ClientHello keeps the original
    // client_random (RFC 8446 §4.1.2).

    Extensions extensions;
    extensions.reserve(8);

    // SNI.
    if (negotiated > ProtocolVersion::SSLv3_0 && !policy.sni.empty())
        extensions.add(ServerNameIndicator{policy.sni});

    // supported_versions — TLS 1.3 only.
    if (negotiated >= ProtocolVersion::TLSv1_3)
    {
        SupportedVersions sv;
        for (auto v : versions)
            sv.addVersion(v);
        extensions.add(std::move(sv));
    }

    // supported_groups.
    std::array<crypto::GroupParams, 8> filteredGroupsBuf{};
    nonstd::span<const crypto::GroupParams> filteredGroups{};

    if (negotiated > ProtocolVersion::SSLv3_0 && !policy.groups.empty())
    {
        const auto ourGroups = crypto::GroupParams::getSupported();
        const std::size_t n = FilterGroups(policy.groups, ourGroups, filteredGroupsBuf);
        casket::ThrowIfFalse(n > 0, "no supported key exchange groups");

        filteredGroups = {filteredGroupsBuf.data(), n};

        SupportedGroups sg;
        for (auto g : filteredGroups)
            sg.addGroup(g);
        extensions.add(std::move(sg));
    }

    // signature_algorithms — TLS 1.2+.
    if (negotiated >= ProtocolVersion::TLSv1_2 && !policy.signatureAlgorithms.empty())
    {
        SignatureAlgorithms sa;
        for (auto s : policy.signatureAlgorithms)
            sa.addScheme(s);
        extensions.add(std::move(sa));
    }

    // key_share / ECDHE.
    if (negotiated >= ProtocolVersion::TLSv1_3)
    {
        casket::ThrowIfFalse(!filteredGroups.empty(), "no common groups for key_share");

        crypto::GroupParams group = filteredGroups.front();

        if (helloRetryRequest_)
        {
            // The server picked a key_share group in HelloRetryRequest
            // (RFC 8446 §4.2.8); the updated ClientHello must offer it.
            group = hrrGroup_;
        }

        ephemeralPrivateKey_ = crypto::GroupParams::generateKeyByParams(group);
        sharedGroupParams_ = group;
        const snet::crypto::GroupParams groups[] = {group};

        KeyShare keyShare(groups);
        keyShare.setPublicKey(0, ephemeralPrivateKey_);
        extensions.add(std::move(keyShare));
    }
    else if (negotiated > ProtocolVersion::SSLv3_0 && !filteredGroups.empty())
    {
        sharedGroupParams_ = filteredGroups.front();
        ephemeralPrivateKey_ = crypto::GroupParams::generateKeyByParams(sharedGroupParams_);
    }

    // TLS 1.0-1.2 flags.
    if (negotiated >= ProtocolVersion::TLSv1_0 && policy.useEncryptThenMac)
        extensions.add(EncryptThenMAC());

    if (negotiated >= ProtocolVersion::TLSv1_0 && policy.useExtendedMasterSecret)
        extensions.add(ExtendedMasterSecret());

    if (negotiated >= ProtocolVersion::TLSv1_0 && !policy.alpn.empty())
        extensions.add(ALPN(policy.alpn));

    // Cipher suites: filter by supported.
    casket::ThrowIfFalse(!policy.suites.empty(), "no cipher suites");

    std::array<std::uint16_t, ClientHello::kMaxSuites> suitesBuf{};
    const std::size_t suitesCount = CipherSuiteManager::getInstance().filterSupported(policy.suites, suitesBuf);
    casket::ThrowIfFalse(suitesCount > 0, "no supported cipher suites");

    ClientHello ch{};
    ch.version = legacyVersion;
    ch.random = clientRandom_;
    ch.sessionID = policy.sessionId;
    ch.extensions = &extensions;

    std::array<std::uint8_t, 1> compressionMethods{0};
    ch.compMethods = {compressionMethods.data(), compressionMethods.size()};

    for (std::size_t i = 0; i < suitesCount; ++i)
    {
        casket::ThrowIfFalse(ch.suites.push_back(suitesBuf[i]), "cipher suite list overflow");
    }

    ch.suites.push_back(casket::make_uint16(0x00, 0xFF));

    record->serializeHandshake(HandshakeMessage(std::move(ch)), 0, *this);
    casket::ThrowIfFalse(addOutgoingRecord(0, record.get()), "outgoing records overflow");
    record.release();

    // The updated ClientHello has been emitted: HelloRetryRequest handled.
    helloRetryRequest_ = false;
}

void Session::processServerHello(const ServerHello& serverHello)
{
    // The real ServerHello ends the HelloRetryRequest exchange; without this
    // the transcript post-processing would keep skipping ServerHello records.
    helloRetryRequest_ = false;

    assert(serverHello.random.size() == TLS_RANDOM_SIZE);
    std::copy_n(serverHello.random.data(), TLS_RANDOM_SIZE, serverRandom_.data());

    if (!serverHello.extensionsData.empty())
    {
        auto type =
            serverHello.isHelloRetryRequest ? HandshakeType::HelloRetryRequestCode : HandshakeType::ServerHelloCode;
        serverExtensions_.deserialize(Side::Server, serverHello.extensionsData, type);

        if (serverExtensions_.has(tls::ExtensionCode::SupportedVersions))
        {
            auto ext = serverExtensions_.get<tls::SupportedVersions>();
            metaInfo_.version = std::move(ext->versions()[0]);
        }

        if (serverExtensions_.has(tls::ExtensionCode::EncryptThenMac))
        {
            recordLayer_.enableEncryptThenMAC();
        }

        if (serverExtensions_.has(tls::ExtensionCode::ExtendedMasterSecret))
        {
            flags_.set(SessionBit::UseExtendedMasterSecret);
        }
    }

    metaInfo_.cipherSuite = CipherSuiteManager::getInstance().getCipherSuiteById(serverHello.cipherSuite);
    casket::ThrowIfFalse(metaInfo_.cipherSuite, "Cipher suite not found");

    if (!flags_.test(SessionBit::Monitor))
    {
        recordLayer_.setVersion(metaInfo_.version);
        fetchAlgorithms();

        if (metaInfo_.version == tls::ProtocolVersion::TLSv1_3 && ephemeralPrivateKey_)
        {
            if (peerPublicKey_)
            {
                /// We know public key by external way
                generateHandshakeSecret(peerPublicKey_, ephemeralPrivateKey_);
            }
            else
            {
                /// We know public key by key share
                auto keyShare = serverExtensions_.get<KeyShare>();
                generateHandshakeSecret(keyShare->getPublicKey(), ephemeralPrivateKey_);
            }
        }
    }
}

void Session::processHelloRetryRequest(const ServerHello& serverHello, nonstd::span<const uint8_t> hrrMessage)
{
    assert(serverHello.isHelloRetryRequest);

    // The cipher suite and version in a HelloRetryRequest are final
    // (RFC 8446 §4.1.4); they also fix the handshake hash algorithm.
    metaInfo_.cipherSuite = CipherSuiteManager::getInstance().getCipherSuiteById(serverHello.cipherSuite);
    casket::ThrowIfFalse(metaInfo_.cipherSuite, "Cipher suite not found");

    serverExtensions_.deserialize(Side::Server, serverHello.extensionsData, HandshakeType::HelloRetryRequestCode);

    if (serverExtensions_.has(tls::ExtensionCode::SupportedVersions))
    {
        auto ext = serverExtensions_.get<tls::SupportedVersions>();
        metaInfo_.version = std::move(ext->versions()[0]);
    }

    // Resolve the handshake hash algorithm before restarting the transcript.
    fetchAlgorithms();

    // RFC 8446 §4.2.8: the HelloRetryRequest key_share carries the group
    // the client must use in its updated ClientHello.
    auto keyShare = serverExtensions_.get<KeyShare>();
    casket::ThrowIfFalse(keyShare != nullptr, "HelloRetryRequest missing key_share");

    hrrGroup_ = keyShare->selectedGroup();
    casket::ThrowIfFalse(hrrGroup_ != crypto::GroupParams::NONE, "HelloRetryRequest key_share: no group selected");

    // Transcript restart (RFC 8446 §4.4.1): replace the initial ClientHello
    // with a synthetic message_hash message holding its hash, then append
    // the HelloRetryRequest itself.
    std::array<uint8_t, EVP_MAX_MD_SIZE> hashBuf{};
    auto transcriptHash = getTranscriptHash(hashBuf);

    const auto hashSize = static_cast<std::uint32_t>(transcriptHash.size());
    casket::ThrowIfFalse(hashSize > 0 && hashSize <= 0xFFFFFF, "unexpected transcript hash size");

    handshakeBuffer_.clear();
    handshakeBuffer_.reserve(hrrMessage.size() + 4 + hashSize);

    // HandshakeCCSCode (254) is the message_hash type reserved by TLS 1.3.
    handshakeBuffer_.push_back(static_cast<std::uint8_t>(HandshakeType::HandshakeCCSCode));
    handshakeBuffer_.push_back(casket::get_byte<1>(hashSize));
    handshakeBuffer_.push_back(casket::get_byte<2>(hashSize));
    handshakeBuffer_.push_back(casket::get_byte<3>(hashSize));
    handshakeBuffer_.insert(handshakeBuffer_.end(), transcriptHash.begin(), transcriptHash.end());

    appendTranscript(hrrMessage);

    helloRetryRequest_ = true;
}

void Session::constructServerHello(const ServerHelloPolicy& policy)
{
    auto record = recordPool_.acquireScoped();
    casket::ThrowIfFalse(record.get() != nullptr, "record pool exhausted");

    // Protocol version: the policy already picked one.
    casket::ThrowIfFalse(policy.version != ProtocolVersion(), "policy: version not set");
    metaInfo_.version = policy.version;
    const ProtocolVersion legacyVersion =
        policy.version >= ProtocolVersion::TLSv1_3 ? ProtocolVersion::TLSv1_2 : policy.version;

    // Cipher suite configuraion.
    casket::ThrowIfFalse(policy.suite != 0, "policy: cipher suite not set");
    metaInfo_.cipherSuite = CipherSuiteManager::getInstance().getCipherSuiteById(policy.suite);
    casket::ThrowIfFalse(metaInfo_.cipherSuite != nullptr, "unknown cipher suite 0x{:04x}", policy.suite);

    Rand::generate(serverRandom_);

    Extensions extensions;
    extensions.reserve(6);

    // legacy_session_id_echo (TLS 1.3) / session_id (TLS 1.2-).
    nonstd::span<const std::uint8_t> sessionId;

    if (policy.version >= ProtocolVersion::TLSv1_3)
    {
        // RFC 8446 §4.1.3: echo legacy_session_id from ClientHello.
        sessionId = policy.sessionId;
    }
    else
    {
        // TLS 1.0-1.2: session_id is the session ID (for resumption).
        // Empty for a full handshake, non-empty for resumption.
        sessionId = policy.sessionId;
    }

    // TLS 1.0-1.2 echo extensions.
    if (policy.version < ProtocolVersion::TLSv1_3)
    {
        if (policy.useExtendedMasterSecret)
        {
            extensions.add(ExtendedMasterSecret());
            flags_.set(SessionBit::UseExtendedMasterSecret);
        }

        if (policy.useEncryptThenMac)
        {
            extensions.add(EncryptThenMAC());
            recordLayer_.enableEncryptThenMAC();
        }

        // RFC 5746: if the client offered renegotiation_info (or SCSV),
        // the server must include an empty renegotiation_info.
        if (policy.useRenegotiationInfo)
        {
            extensions.add(RenegotiationExtension());
        }
    }

    // TLS 1.3: supported_versions and key_share.
    if (policy.version >= ProtocolVersion::TLSv1_3)
    {
        // supported_versions is mandatory (RFC 8446 §4.2.1).
        SupportedVersions sv;
        sv.addVersion(policy.version);
        extensions.add(std::move(sv));

        casket::ThrowIfFalse(policy.group != crypto::GroupParams::NONE, "policy: key_share group not set");

        auto* clientKeyShare = clientExtensions_.get<KeyShare>();
        casket::ThrowIfFalse(clientKeyShare != nullptr, "TLS 1.3 ClientHello missing key_share");

        // Client's public key for the selected group. The peer may offer groups
        // we do not implement (e.g. X25519MLKEM768) before the chosen one, so
        // the entry must be located by group, not by position.
        std::vector<crypto::GroupParams> offeredGroups;
        clientKeyShare->offeredGroups(offeredGroups);
        const auto entry = std::find(offeredGroups.begin(), offeredGroups.end(), policy.group);
        casket::ThrowIfFalse(entry != offeredGroups.end(),
                             "key_share: no entry for selected group {}",
                             policy.group.wireCode());
        auto peerKey = clientKeyShare->getPublicKey(static_cast<std::size_t>(
            std::distance(offeredGroups.begin(), entry)));
        casket::ThrowIfFalse(peerKey, "key_share: cannot reconstruct peer key");

        // Generate the server's ephemeral key for the same group.
        auto serverEphKey = crypto::GroupParams::generateKeyByParams(policy.group);

        // Build a new KeyShare with exactly one entry (RFC 8446 §4.2.8).
        KeyShare serverKeyShare(policy.group, serverEphKey);

        // Persist session state.
        peerPublicKey_ = std::move(peerKey);
        ephemeralPrivateKey_ = std::move(serverEphKey);
        sharedGroupParams_ = policy.group;

        extensions.add(ExtensionVariant(std::move(serverKeyShare)));
    }

    // Resolve ciphers/hashes BEFORE generateHandshakeSecret(), which depends on handshakeHashAlg_.
    recordLayer_.setVersion(metaInfo_.version);
    fetchAlgorithms();

    // TLS 1.3: derive the handshake secret from ECDHE.
    // NOTE: peerPublicKey_ is the CLIENT's public key.
    if (!flags_.test(SessionBit::Monitor) && policy.version >= ProtocolVersion::TLSv1_3)
    {
        casket::ThrowIfFalse(ephemeralPrivateKey_ != nullptr, "no ephemeral private key");
        casket::ThrowIfFalse(peerPublicKey_ != nullptr, "no peer public key");
        generateHandshakeSecret(peerPublicKey_.get(), ephemeralPrivateKey_.get());
    }

    ServerHello sh{};
    sh.version = legacyVersion;
    sh.random = serverRandom_;
    sh.cipherSuite = policy.suite;
    sh.compMethod = 0;
    sh.sessionID = sessionId;
    sh.extensions = &extensions;

    record->serializeHandshake(HandshakeMessage(std::move(sh)), /*sideIndex=*/1, *this);
    casket::ThrowIfFalse(addOutgoingRecord(1, record.get()), "outgoing records overflow");
    record.release();
}

void Session::processEncryptedExtensions(const EncryptedExtensions& encryptedExtensions)
{
    serverEncExtensions_.deserialize(
        Side::Server, encryptedExtensions.rawExtensions, HandshakeType::EncryptedExtensionsCode);
}

void Session::constructEncryptedExtensions(const int8_t sideIndex)
{
    auto record = recordPool_.acquireScoped();
    casket::ThrowIfFalse(record.get() != nullptr, "record pool exhausted");

    record->serializeHandshake(HandshakeMessage(EncryptedExtensions()), sideIndex, *this);

    casket::ThrowIfFalse(addOutgoingRecord(sideIndex, record.get()), "outgoing records overflow");
    record.release();
}

void Session::processCertificate(const int8_t sideIndex, const Certificate& certificate)
{
    if (std::holds_alternative<TLSv13Certificate>(certificate.message))
    {
        const auto& message = std::get<TLSv13Certificate>(certificate.message);
        if (sideIndex == 0)
        {
            clientCert_ = crypto::Cert::fromBuffer(message.entryList[0].certData);
        }
        else
        {
            serverCert_ = crypto::Cert::fromBuffer(message.entryList[0].certData);
        }

        if (verifyPeerCertificate_)
        {
            peerChain_.clear();
            for (std::size_t i = 1; i < message.entryCount; ++i)
            {
                peerChain_.push_back(crypto::Cert::fromBuffer(message.entryList[i].certData));
            }
        }
    }
    else if (std::holds_alternative<TLSv1Certificate>(certificate.message))
    {
        const auto& message = std::get<TLSv1Certificate>(certificate.message);
        if (sideIndex == 0)
        {
            clientCert_ = crypto::Cert::fromBuffer(message.entryList[0].certData);
        }
        else
        {
            serverCert_ = crypto::Cert::fromBuffer(message.entryList[0].certData);
        }

        if (verifyPeerCertificate_)
        {
            peerChain_.clear();
            for (std::size_t i = 1; i < message.entryCount; ++i)
            {
                peerChain_.push_back(crypto::Cert::fromBuffer(message.entryList[i].certData));
            }
        }
    }

    if (verifyPeerCertificate_)
    {
        verifyPeerCertificate(sideIndex);
    }
}

void Session::addTrustedCertificate(X509Cert* cert)
{
    casket::ThrowIfTrue(cert == nullptr, "Null trust anchor");

    if (!trustStore_)
    {
        trustStore_.emplace();
    }

    trustStore_->addCA(cert);
}

void Session::verifyPeerCertificate(const int8_t sideIndex)
{
    auto leaf = sideIndex == 0 ? clientCert_.get() : serverCert_.get();
    casket::ThrowIfTrue(leaf == nullptr, "Peer certificate missing");
    casket::ThrowIfTrue(!trustStore_, "No trusted certificates configured");

    crypto::CertVerifier verifier{*trustStore_};

    if (!peerChain_.empty())
    {
        // The store context clones the chain internally, so a borrowed stack
        // referencing the owned peerChain_ entries is enough here.
        CertStack0Ptr chain(sk_X509_new_null());
        crypto::ThrowIfTrue(chain == nullptr);

        for (auto& cert : peerChain_)
        {
            crypto::ThrowIfTrue(sk_X509_push(chain.get(), cert.get()) <= 0);
        }

        verifier.setChain(chain.get());
    }

    const auto ec = verifier.verify(leaf);
    casket::ThrowIfFalse(!ec, "Peer certificate verification failed: {}", ec.message());
}

void Session::constructCertificate(const int8_t sideIndex)
{
    auto record = recordPool_.acquireScoped();
    casket::ThrowIfFalse(record.get() != nullptr, "record pool exhausted");

    Certificate certificate;

    if (metaInfo_.version == ProtocolVersion::TLSv1_3)
    {
        TLSv13Certificate message;
        TLSv13Certificate::Entry entry;

        entry.cert = sideIndex == 0 ? clientCert_.get() : serverCert_.get();
        entry.extensions = nullptr;

        if (const auto* certRequest = getCertificateRequest())
        {
            message.requestContext = nonstd::span<const uint8_t>(certRequest->context);
        }

        message.entryList[0] = std::move(entry);
        message.entryCount = 1;

        certificate.message = std::move(message);

        record->serializeHandshake(HandshakeMessage(std::move(certificate)), sideIndex, *this);
    }
    else
    {
        TLSv1Certificate message;
        TLSv1Certificate::Entry entry;

        entry.cert = sideIndex == 0 ? clientCert_.get() : serverCert_.get();

        message.entryList[0] = std::move(entry);
        message.entryCount = 1;

        certificate.message = std::move(message);

        record->serializeHandshake(HandshakeMessage(std::move(certificate)), sideIndex, *this);
    }

    casket::ThrowIfFalse(addOutgoingRecord(sideIndex, record.get()), "outgoing records overflow");
    record.release();
}

void Session::processCertificateRequest(const std::int8_t sideIndex, const CertificateRequest& certRequest)
{
    (void)sideIndex;

    ReceivedCertificateRequest request;

    if (const auto* tls13 = std::get_if<TLSv13CertificateRequest>(&certRequest.message))
    {
        request.version = ProtocolVersion::TLSv1_3;
        request.context.assign(tls13->certRequestContext.begin(), tls13->certRequestContext.end());
        request.extsData.assign(tls13->extensionsData.begin(), tls13->extensionsData.end());
    }
    else if (const auto* tls12 = std::get_if<TLSv12CertificateRequest>(&certRequest.message))
    {
        request.version = metaInfo_.version;
        request.certTypes.assign(tls12->certTypes.begin(), tls12->certTypes.end());
        request.sigAlgs.assign(tls12->supportedSigAlgs.begin(), tls12->supportedSigAlgs.end());
        request.authorities.assign(tls12->certAuthorities.begin(), tls12->certAuthorities.end());
    }
    else if (const auto* tls1 = std::get_if<TLSv1CertificateRequest>(&certRequest.message))
    {
        request.version = metaInfo_.version;
        request.certTypes.assign(tls1->certTypes.begin(), tls1->certTypes.end());
        request.authorities.assign(tls1->certAuthorities.begin(), tls1->certAuthorities.end());
    }

    receivedCertRequest_ = std::move(request);
}

void Session::processCertificateVerify(const int8_t sideIndex, const CertificateVerify& certVerify)
{
    KeyPtr publicKey{nullptr};
    HashAlg hash{nullptr};

    if (metaInfo_.version == ProtocolVersion::TLSv1_3)
    {
        if (sideIndex == 0)
        {
            publicKey = Cert::publicKey(clientCert_);
        }
        else
        {
            publicKey = Cert::publicKey(serverCert_);
        }

        std::array<uint8_t, EVP_MAX_MD_SIZE> buffer;
        auto transcriptHash = getTranscriptHash(buffer);
        HashTraits::resetContext(hashCtx_);
        CertificateVerify::doTLSv13Verify(certVerify, sideIndex, hashCtx_, publicKey, transcriptHash);
    }
    else if (metaInfo_.version <= ProtocolVersion::TLSv1_2)
    {
        casket::ThrowIfFalse(sideIndex == 0, "CertificateVerify: invalid side index");
        auto publicKey = Cert::publicKey(clientCert_);

        if (certVerify.scheme.isSet())
        {
            auto hashName = certVerify.scheme.getHashAlgorithm();
            if (!casket::equals(hashName, "UNDEF"))
            {
                hash = CryptoManager::getInstance().fetchDigest(hashName);
            }
        }
        else if (metaInfo_.version < ProtocolVersion::TLSv1_2 && AsymmKey::isAlgorithm(publicKey, "RSA"))
        {
            hash = CryptoManager::getInstance().fetchDigest(SN_md5_sha1);
        }
        else
        {
            hash = CryptoManager::getInstance().fetchDigest(CipherSuiteGetHmacDigestName(metaInfo_.cipherSuite));
        }

        HashTraits::resetContext(hashCtx_);
        Signature::verifyMessage(
            hashCtx_, certVerify.scheme.getKeyAlgorithm(), hash, publicKey, certVerify.signature, handshakeBuffer_);
    }
}

void Session::constructCertificateVerify(const int8_t sideIndex)
{
    auto record = recordPool_.acquireScoped();
    casket::ThrowIfFalse(record.get() != nullptr, "record pool exhausted");

    if (metaInfo_.version == ProtocolVersion::TLSv1_3)
    {
        CertificateVerify certVerify;
        std::array<uint8_t, EVP_MAX_MD_SIZE> transcriptHashBuffer;

        Key* privateKey = (sideIndex == 1 ? serverKey_.get() : clientKey_.get());
        casket::ThrowIfTrue(privateKey == nullptr, "No private key to sign CertificateVerify");

        // The scheme must be acceptable to the peer: when the server signs, the
        // client's SignatureAlgorithms extension applies; when the client signs,
        // the CertificateRequest extensions take precedence, then the server's
        // encrypted extensions.
        Extensions crExtensions;
        const Extensions* peerExtensions = &clientExtensions_;
        if (sideIndex == 0)
        {
            if (receivedCertRequest_ && !receivedCertRequest_->extsData.empty())
            {
                crExtensions.deserialize(Side::Server,
                                         nonstd::span<const uint8_t>(receivedCertRequest_->extsData),
                                         HandshakeType::CertificateRequestCode);
            }

            if (crExtensions.has<SignatureAlgorithms>())
            {
                peerExtensions = &crExtensions;
            }
            else if (serverEncExtensions_.has<SignatureAlgorithms>())
            {
                peerExtensions = &serverEncExtensions_;
            }
        }

        ThrowIfFalse(peerExtensions->has<SignatureAlgorithms>(), "SignatureAlgorithms extensions not found");
        auto sigAlgs = peerExtensions->get<SignatureAlgorithms>();
        auto scheme =
            ChooseSignatureScheme(privateKey, SignatureScheme::supportedSchemes(), sigAlgs->supportedSchemes());
        auto transcriptHash = getTranscriptHash(transcriptHashBuffer);
        std::array<uint8_t, MAX_SIGNATURE_SIZE> signatureBuffer;
        const int signatureKeySize = crypto::AsymmKey::getKeySize(privateKey);
        casket::ThrowIfTrue(signatureKeySize <= 0 || static_cast<size_t>(signatureKeySize) > signatureBuffer.size(),
                            "Private key size exceeds signature buffer");
        auto signature =
            CertificateVerify::doTLSv13Sign(scheme, sideIndex, hashCtx_, privateKey, transcriptHash, signatureBuffer);

        certVerify.scheme = scheme;
        certVerify.signature = signature;

        record->serializeHandshake(HandshakeMessage(std::move(certVerify)), sideIndex, *this);
    }

    casket::ThrowIfFalse(addOutgoingRecord(sideIndex, record.get()), "outgoing records overflow");
    record.release();
}

void Session::constructServerHelloDone(const int8_t sideIndex)
{
    auto record = recordPool_.acquireScoped();
    casket::ThrowIfFalse(record.get() != nullptr, "record pool exhausted");

    record->serializeHandshake(HandshakeMessage(ServerHelloDone()), sideIndex, *this);

    casket::ThrowIfFalse(addOutgoingRecord(sideIndex, record.get()), "outgoing records overflow");
    record.release();
}

void Session::processServerKeyExchange(const ServerKeyExchange& keyExchange)
{
    if (std::holds_alternative<EcdheParams>(keyExchange.params))
    {
        const auto& ecdhe = std::get<EcdheParams>(keyExchange.params);
        sharedGroupParams_ = ecdhe.curveID;

        KeyPtr publicKey = GroupParams::generateParams(sharedGroupParams_);
        AsymmKey::setEncodedPublicKey(publicKey, ecdhe.publicPoint);
        peerPublicKey_ = std::move(publicKey);
    }
    else if (std::holds_alternative<DhParams>(keyExchange.params))
    {
        const auto& dhe = std::get<DhParams>(keyExchange.params);
        casket::ThrowIfTrue(dhe.prime.empty() || dhe.generator.empty() || dhe.publicValue.empty(),
                            "Incomplete DH parameters in ServerKeyExchange");

        auto params = GroupParams::generateDhParams(dhe.prime, dhe.generator);
        ephemeralPrivateKey_ = GroupParams::generateKeyByParams(params);

        KeyPtr publicKey = GroupParams::generateDhParams(dhe.prime, dhe.generator);
        AsymmKey::setEncodedPublicKey(publicKey, dhe.publicValue);
        peerPublicKey_ = std::move(publicKey);
    }

    /// RFC 4492: section-5.4
    if (!keyExchange.signature.empty())
    {
        auto publicKey = Cert::publicKey(serverCert_);
        auto scheme = keyExchange.scheme;
        auto signature = keyExchange.signature;
        auto hash = resolveSignatureHash(scheme, metaInfo_, publicKey);

        casket::ThrowIfTrue(keyExchange.data.size() > MAX_PLAINTEXT_SIZE, "Server key exchange data too large");
        std::array<uint8_t, MAX_PLAINTEXT_SIZE + 2 * TLS_RANDOM_SIZE> tbsBuffer;

        std::copy(clientRandom_.begin(), clientRandom_.end(), tbsBuffer.data());
        std::copy(serverRandom_.begin(), serverRandom_.end(), tbsBuffer.data() + TLS_RANDOM_SIZE);
        std::copy(keyExchange.data.begin(), keyExchange.data.end(), tbsBuffer.data() + 2 * TLS_RANDOM_SIZE);

        const nonstd::span<const uint8_t> tbs(tbsBuffer.data(), 2 * TLS_RANDOM_SIZE + keyExchange.data.size());

        HashTraits::resetContext(hashCtx_);
        Signature::verifyMessage(hashCtx_, scheme.getKeyAlgorithm(), hash, publicKey, signature, tbs);
    }
}

void Session::constructServerKeyExchange(const int8_t sideIndex)
{
    auto record = recordPool_.acquireScoped();
    casket::ThrowIfFalse(record.get() != nullptr, "record pool exhausted");

    ServerKeyExchange keyExchange;

    const auto& supportedGroupsByPeer = clientExtensions_.get<SupportedGroups>();

    std::array<uint8_t, 2 * TLS_RANDOM_SIZE + MAX_SKX_PARAMS_SIZE> tbsBuffer;
    size_t tbsLength = 0;
    size_t tbsParamsStart = 0;

    std::copy(clientRandom_.begin(), clientRandom_.end(), tbsBuffer.data() + tbsLength);
    tbsLength += TLS_RANDOM_SIZE;

    std::copy(serverRandom_.begin(), serverRandom_.end(), tbsBuffer.data() + tbsLength);
    tbsLength += TLS_RANDOM_SIZE;

    tbsParamsStart = tbsLength;

    std::array<uint8_t, MAX_SIGNATURE_SIZE> signatureBuffer;
    const int signatureKeySize = crypto::AsymmKey::getKeySize(serverKey_);
    casket::ThrowIfTrue(signatureKeySize <= 0 || static_cast<size_t>(signatureKeySize) > signatureBuffer.size(),
                        "Server key size exceeds signature buffer");
    auto kex = CipherSuiteGetKeyExchange(metaInfo_.cipherSuite);

    if (kex == NID_kx_dhe)
    {
        auto& dheParams = keyExchange.params.emplace<DhParams>();

        // RFC 7919 ffdhe2048: predefined parameters, no expensive paramgen.
        auto params = GroupParams::generateParams(GroupParams::FFDHE_2048);
        ephemeralPrivateKey_ = GroupParams::generateKeyByParams(params);

        dhPrime_ = AsymmKey::getDhPrime(params);
        dhGenerator_ = AsymmKey::getDhGenerator(params);

        auto encodedKey = AsymmKey::getEncodedPublicKey(ephemeralPrivateKey_);

        dheParams.prime = {dhPrime_.data(), dhPrime_.size()};
        dheParams.generator = {dhGenerator_.data(), dhGenerator_.size()};
        dheParams.publicValue = encodedKey;

        auto serializedLength =
            dheParams.serialize({tbsBuffer.data() + tbsParamsStart, tbsBuffer.size() - tbsParamsStart});
        keyExchange.data = {tbsBuffer.data() + tbsParamsStart, serializedLength};
        tbsLength += serializedLength;
    }
    else if (kex == NID_kx_ecdhe || kex == NID_kx_ecdhe_psk)
    {
        std::array<crypto::GroupParams, 64> ecGroups;
        const size_t ecGroupsCount = supportedGroupsByPeer->getEcGroups(ecGroups);
        sharedGroupParams_ = ChooseKeyExchangeGroup({ecGroups.data(), ecGroupsCount}, {});
        casket::ThrowIfTrue(sharedGroupParams_ == GroupParams::NONE, "No shared ECC group with client");

        ephemeralPrivateKey_ = GroupParams::generateKeyByParams(sharedGroupParams_);

        auto& ecdheParams = keyExchange.params.emplace<EcdheParams>();
        auto encodedKey = AsymmKey::getEncodedPublicKey(ephemeralPrivateKey_);

        ecdheParams.curveType = 3;
        ecdheParams.curveID = sharedGroupParams_;
        ecdheParams.publicPoint = encodedKey;

        auto serializedLength =
            ecdheParams.serialize({tbsBuffer.data() + tbsParamsStart, tbsBuffer.size() - tbsParamsStart});
        keyExchange.data = {tbsBuffer.data() + tbsParamsStart, serializedLength};
        tbsLength += serializedLength;
    }
    else if (kex != NID_kx_psk)
    {
        throw std::runtime_error("ServerKeyExchange::serialize: Unsupported kex type");
    }

    auto auth = CipherSuiteGetAuth(metaInfo_.cipherSuite);
    if (auth == NID_auth_rsa || auth == NID_auth_dss || auth == NID_auth_ecdsa)
    {
        crypto::SignatureScheme scheme{};

        const SignatureAlgorithms* peerSigAlgs = clientExtensions_.get<SignatureAlgorithms>();
        if (peerSigAlgs)
        {
            auto peerSchemes = peerSigAlgs->supportedSchemes();
            scheme = ChooseSignatureScheme(serverKey_, SignatureScheme::supportedSchemes(), peerSchemes);
            casket::ThrowIfFalse(scheme.isSet(), "no suitable signature scheme");
        }
        else
        {
            casket::ThrowIfTrue(metaInfo_.version >= ProtocolVersion::TLSv1_3,
                                "TLS 1.3 requires signature_algorithms extension");
        }

        if (metaInfo_.version == ProtocolVersion::TLSv1_2)
        {
            keyExchange.scheme = scheme;
        }

        auto hash = resolveSignatureHash(scheme, metaInfo_, serverKey_);
        keyExchange.signature = Signature::signMessage(
            hashCtx_, scheme.getKeyAlgorithm(), hash, serverKey_, signatureBuffer, {tbsBuffer.data(), tbsLength});
    }

    record->serializeHandshake(HandshakeMessage(std::move(keyExchange)), sideIndex, *this);
    casket::ThrowIfFalse(addOutgoingRecord(sideIndex, record.get()), "outgoing records overflow");
    record.release();
}

void Session::processClientKeyExchange(const ClientKeyExchange& keyExchange)
{
    if (flags_.test(SessionBit::Monitor) || !keyInfo_.masterSecret.empty())
    {
        return;
    }

    if (std::holds_alternative<ClientEcdhPublic>(keyExchange.params))
    {
        const auto& params = std::get<ClientEcdhPublic>(keyExchange.params);
        KeyPtr publicKey = GroupParams::generateParams(sharedGroupParams_);
        AsymmKey::setEncodedPublicKey(publicKey, params.ecdhPublic);
        peerPublicKey_ = std::move(publicKey);
        std::array<uint8_t, MAX_DERIVED_SECRET_SIZE> pmsBuffer;
        const size_t pmsLength = GroupParams::deriveSecret(ephemeralPrivateKey_, peerPublicKey_, false, pmsBuffer);
        PMS_.assign(pmsBuffer.data(), pmsBuffer.data() + pmsLength);
    }
    else if (std::holds_alternative<ClientDhPublic>(keyExchange.params))
    {
        const auto& params = std::get<ClientDhPublic>(keyExchange.params);
        casket::ThrowIfTrue(dhPrime_.empty() || dhGenerator_.empty() || params.dhPublic.empty(),
                            "Incomplete DH key exchange data");

        KeyPtr publicKey = GroupParams::generateDhParams(dhPrime_, dhGenerator_);
        AsymmKey::setEncodedPublicKey(publicKey, params.dhPublic);
        peerPublicKey_ = std::move(publicKey);

        std::array<uint8_t, MAX_DERIVED_SECRET_SIZE> pmsBuffer;
        const size_t pmsLength = GroupParams::deriveSecret(ephemeralPrivateKey_, peerPublicKey_, false, pmsBuffer);
        PMS_.assign(pmsBuffer.data(), pmsBuffer.data() + pmsLength);
    }
    else if (std::holds_alternative<EncryptedPreMasterSecret>(keyExchange.params))
    {
        const auto& msg = std::get<EncryptedPreMasterSecret>(keyExchange.params);

        auto ctx = crypto::CryptoManager::getInstance().createKeyContext(serverKey_);
        crypto::ThrowIfFalse(ctx != nullptr);

        crypto::ThrowIfFalse(0 < EVP_PKEY_decrypt_init(ctx));

#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)

        crypto::ThrowIfFalse(0 < EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_WITH_TLS_PADDING));

        OSSL_PARAM params[2];
        unsigned int value = metaInfo_.version.code();
        params[0] = OSSL_PARAM_construct_uint(OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION, &value);
        params[1] = OSSL_PARAM_construct_end();

        crypto::ThrowIfFalse(0 < EVP_PKEY_CTX_set_params(ctx, params));

#else  /// ^(OPENSSL_VERSION_NUMBER >= 0x30000000L)
        crypto::ThrowIfFalse(0 < EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING));
#endif /// !(OPENSSL_VERSION_NUMBER >= 0x30000000L)

#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)

        size_t size{0};
        crypto::ThrowIfFalse(
            0 < EVP_PKEY_decrypt(ctx, nullptr, &size, msg.preMasterSecret.data(), msg.preMasterSecret.size()));
        crypto::ThrowIfTrue(size > SSL_MAX_MASTER_KEY_LENGTH, "Premaster secret too large");

        crypto::SecureArray<std::uint8_t, SSL_MAX_MASTER_KEY_LENGTH> pms;
        pms.resize(size);
        crypto::ThrowIfFalse(
            0 < EVP_PKEY_decrypt(ctx, pms.data(), &size, msg.preMasterSecret.data(), msg.preMasterSecret.size()));

        setPremasterSecret(nonstd::span<const std::uint8_t>(pms.data(), size));

#else  /// ^(OPENSSL_VERSION_NUMBER >= 0x30000000L)

        // RFC 5246, 7.4.7.1 (Bleichenbacher countermeasure): any error during
        // decryption or version check must not be reported to the peer.  Use a
        // random premaster secret instead so the handshake fails only later,
        // at Finished, without leaking a padding oracle.
        crypto::SecureArray<std::uint8_t, MAX_SIGNATURE_SIZE> decrypted;
        decrypted.resize(static_cast<std::size_t>(EVP_PKEY_size(serverKey_)));

        size_t size{0};
        bool ok = EVP_PKEY_decrypt(
                      ctx, decrypted.data(), &size, msg.preMasterSecret.data(), msg.preMasterSecret.size())
                  > 0;
        ok = ok && size == SSL_MAX_MASTER_KEY_LENGTH;

        if (ok)
        {
            const uint16_t value = metaInfo_.version.code();
            ok = decrypted[0] == casket::get_byte<0>(value) && decrypted[1] == casket::get_byte<1>(value);
        }

        if (!ok)
        {
            size = SSL_MAX_MASTER_KEY_LENGTH;
            Rand::generate(nonstd::span<std::uint8_t>(decrypted.data(), size));
        }

        setPremasterSecret(nonstd::span<const std::uint8_t>(decrypted.data(), size));

#endif /// !(OPENSSL_VERSION_NUMBER >= 0x30000000L)
    }
}

void Session::constructClientKeyExchange(const int8_t sideIndex)
{
    auto record = recordPool_.acquireScoped();
    casket::ThrowIfFalse(record.get() != nullptr, "record pool exhausted");

    ClientKeyExchange keyExchange;

    auto kex = CipherSuiteGetKeyExchange(metaInfo_.cipherSuite);
    if (kex == NID_kx_ecdhe)
    {
        std::vector<uint8_t> publicKey;
        ephemeralPrivateKey_ = GroupParams::generateKeyByParams(sharedGroupParams_);
        publicKey = AsymmKey::getEncodedPublicKey(ephemeralPrivateKey_);

        auto& ecdh = keyExchange.params.emplace<ClientEcdhPublic>();
        ecdh.ecdhPublic = publicKey;
        std::array<uint8_t, MAX_DERIVED_SECRET_SIZE> pmsBuffer;
        const size_t pmsLength = GroupParams::deriveSecret(ephemeralPrivateKey_, peerPublicKey_, false, pmsBuffer);
        PMS_.assign(pmsBuffer.data(), pmsBuffer.data() + pmsLength);
        record->serializeHandshake(HandshakeMessage(std::move(keyExchange)), sideIndex, *this);
    }
    else if (kex == NID_kx_dhe)
    {
        // Ephemeral and peer keys were set up in processServerKeyExchange().
        std::vector<uint8_t> publicKey = AsymmKey::getEncodedPublicKey(ephemeralPrivateKey_);

        auto& dh = keyExchange.params.emplace<ClientDhPublic>();
        dh.dhPublic = publicKey;

        std::array<uint8_t, MAX_DERIVED_SECRET_SIZE> pmsBuffer;
        const size_t pmsLength = GroupParams::deriveSecret(ephemeralPrivateKey_, peerPublicKey_, false, pmsBuffer);
        PMS_.assign(pmsBuffer.data(), pmsBuffer.data() + pmsLength);

        record->serializeHandshake(HandshakeMessage(std::move(keyExchange)), sideIndex, *this);
    }
    else if (kex == NID_kx_rsa)
    {
        PMS_.resize(SSL_MAX_MASTER_KEY_LENGTH);
        auto pms = nonstd::span<uint8_t>(PMS_);

        uint16_t value = metaInfo_.version.code();
        pms[0] = casket::get_byte<0>(value);
        pms[1] = casket::get_byte<1>(value);

        Rand::generate(pms.subspan(2));

        auto serverKey = X509_get0_pubkey(serverCert_);

        auto ctx = crypto::CryptoManager::getInstance().createKeyContext(serverKey);
        crypto::ThrowIfFalse(ctx != nullptr);

        crypto::ThrowIfFalse(0 < EVP_PKEY_encrypt_init(ctx));
        size_t size{0};
        crypto::ThrowIfFalse(0 < EVP_PKEY_encrypt(ctx, nullptr, &size, PMS_.data(), PMS_.size()));
        crypto::ThrowIfTrue(size > MAX_SIGNATURE_SIZE, "Encrypted premaster secret too large");

        std::array<std::uint8_t, MAX_SIGNATURE_SIZE> encryptedData;
        crypto::ThrowIfFalse(0 < EVP_PKEY_encrypt(ctx, encryptedData.data(), &size, PMS_.data(), PMS_.size()));

        auto& params = keyExchange.params.emplace<EncryptedPreMasterSecret>();
        params.preMasterSecret = {encryptedData.data(), size};
        record->serializeHandshake(HandshakeMessage(std::move(keyExchange)), sideIndex, *this);
    }

    casket::ThrowIfFalse(addOutgoingRecord(sideIndex, record.get()), "outgoing records overflow");
    record.release();
}

nonstd::span<uint8_t> ComputeTLSv13FinishedMac(nonstd::span<const uint8_t> secret,
                                               nonstd::span<const uint8_t> transcriptHash,
                                               nonstd::span<uint8_t> sigBuffer, HashCtx* hashCtx,
                                               const MetaInfo& metaInfo)
{
    const auto& digest = CipherSuiteGetHandshakeDigest(metaInfo.cipherSuite);
    const auto digestName = HashTraits::getName(digest);

    crypto::SecureArray<uint8_t, TLS_MAX_MAC_LENGTH> finishedKey;
    size_t keySize = HashTraits::getSize(digest);

    crypto::DeriveFinishedKey(digestName, secret, {finishedKey.data(), keySize});

    crypto::KeyPtr hmacKey(EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC, nullptr, finishedKey.data(), keySize));
    ThrowIfFalse(hmacKey);

    Signature::signInit(hashCtx, digest, hmacKey);
    Signature::signUpdate(hashCtx, transcriptHash);
    return Signature::signFinal(hashCtx, sigBuffer);
}

void Session::processFinished(const std::int8_t sideIndex, const Finished& finished)
{
    /// Check Finished data

    switch (metaInfo_.version.code())
    {
    case ProtocolVersion::TLSv1_3:
    {
        if (!keyInfo_.clientHndTrafficSecret.empty() || !keyInfo_.serverHndTrafficSecret.empty())
        {
            std::array<uint8_t, EVP_MAX_MD_SIZE> hashBuffer;
            auto transcriptHash = getTranscriptHash(hashBuffer);

            std::array<uint8_t, TLS_MAX_MAC_LENGTH> sigBuffer;
            const auto& secret = (sideIndex == 0 ? keyInfo_.clientHndTrafficSecret : keyInfo_.serverHndTrafficSecret);
            auto actual = ComputeTLSv13FinishedMac(secret, transcriptHash, sigBuffer, hashCtx_, metaInfo_);

            casket::ThrowIfFalse(finished.verifyData.size() == actual.size() &&
                                     std::equal(finished.verifyData.begin(), finished.verifyData.end(), actual.begin()),
                                 "Bad Finished MAC");
        }
        break;
    }
    case ProtocolVersion::TLSv1_2:
    case ProtocolVersion::TLSv1_1:
    case ProtocolVersion::TLSv1_0:
    {
        if (!keyInfo_.masterSecret.empty())
        {
            std::array<uint8_t, EVP_MAX_MD_SIZE> buffer;
            auto transcriptHash = getTranscriptHash(buffer);

            std::array<uint8_t, TLS1_FINISH_MAC_LENGTH> actual;

            PRF(keyInfo_.masterSecret,
                (sideIndex == 0 ? "client finished" : "server finished"),
                transcriptHash,
                {},
                actual);

            casket::ThrowIfFalse(finished.verifyData.size() == actual.size() &&
                                     std::equal(finished.verifyData.begin(), finished.verifyData.end(), actual.begin()),
                                 "Bad Finished MAC");
        }
        break;
    }
    case ProtocolVersion::SSLv3_0:
    {
        if (keyInfo_.masterSecret.empty())
        {
            break;
        }

        std::array<uint8_t, crypto::kSsl3FinishedSize> actual{};
        crypto::ssl3FinishedMac(keyInfo_.masterSecret, handshakeBuffer_, sideIndex, actual);

        casket::ThrowIfFalse(finished.verifyData.size() == actual.size() &&
                                 std::equal(finished.verifyData.begin(), finished.verifyData.end(), actual.begin()),
                             "Bad Finished MAC (SSLv3)");
        break;
    }
    }
}

void Session::constructFinished(const int8_t sideIndex)
{
    auto record = recordPool_.acquireScoped();
    casket::ThrowIfFalse(record.get() != nullptr, "record pool exhausted");

    switch (metaInfo_.version.code())
    {
    case ProtocolVersion::TLSv1_3:
    {
        Finished finished;

        std::array<uint8_t, EVP_MAX_MD_SIZE> hashBuffer;
        auto transcriptHash = getTranscriptHash(hashBuffer);

        std::array<uint8_t, TLS_MAX_MAC_LENGTH> sigBuffer;
        const auto& secret = (sideIndex == 0 ? keyInfo_.clientHndTrafficSecret : keyInfo_.serverHndTrafficSecret);

        finished.verifyData = ComputeTLSv13FinishedMac(secret, transcriptHash, sigBuffer, hashCtx_, metaInfo_);

        record->serializeHandshake(HandshakeMessage(std::move(finished)), sideIndex, *this);
        break;
    }
    case ProtocolVersion::TLSv1_2:
    case ProtocolVersion::TLSv1_1:
    case ProtocolVersion::TLSv1_0:
    {
        Finished finished;

        std::array<uint8_t, EVP_MAX_MD_SIZE> buffer;
        auto transcriptHash = getTranscriptHash(buffer);

        std::array<uint8_t, TLS1_FINISH_MAC_LENGTH> actual;

        PRF(keyInfo_.masterSecret, (sideIndex == 0 ? "client finished" : "server finished"), transcriptHash, {}, actual);

        finished.verifyData = actual;

        record->serializeHandshake(HandshakeMessage(std::move(finished)), sideIndex, *this);
        break;
    }
    case ProtocolVersion::SSLv3_0:
    {
        if (keyInfo_.masterSecret.empty())
        {
            break;
        }

        Finished finished;
        std::array<uint8_t, crypto::kSsl3FinishedSize> mac{};
        crypto::ssl3FinishedMac(keyInfo_.masterSecret, handshakeBuffer_, sideIndex, mac);

        finished.verifyData = {mac.begin(), mac.end()};
        record->serializeHandshake(HandshakeMessage(std::move(finished)), sideIndex, *this);
        break;
    }
    }

    casket::ThrowIfFalse(addOutgoingRecord(sideIndex, record.get()), "outgoing records overflow");
    record.release();
}

void Session::processNewSessionTicket(const NewSessionTicket& sessionTicket)
{
    ReceivedSessionTicket ticket;
    ticket.receivedAt = std::chrono::steady_clock::now();

    if (const auto* tls13 = std::get_if<TLSv13NewSessionTicket>(&sessionTicket.message))
    {
        ticket.version = ProtocolVersion::TLSv1_3;
        ticket.ticketLifetime = tls13->ticketLifetime;
        ticket.ticketAgeAdd = tls13->ticketAgeAdd;
        ticket.ticketNonce.assign(tls13->ticketNonce.begin(), tls13->ticketNonce.end());
        ticket.ticket.assign(tls13->ticket.begin(), tls13->ticket.end());
        ticket.extsData.assign(tls13->extsData.begin(), tls13->extsData.end());
    }
    else if (const auto* tls12 = std::get_if<TLSv1NewSessionTicket>(&sessionTicket.message))
    {
        ticket.version = metaInfo_.version;
        ticket.ticketLifetime = tls12->ticketLifetime;
        ticket.ticket.assign(tls12->ticket.begin(), tls12->ticket.end());
    }

    receivedTicket_ = std::move(ticket);
    ++sessionTicketCount_;
}

void Session::processKeyUpdate(const std::int8_t sideIndex, const KeyUpdate& keyUpdate)
{
    (void)keyUpdate;

    // RFC 8446, 4.6.3: rotate RECEIVING keys for the peer that sent KeyUpdate.
    // This is required in both normal and monitor modes — otherwise subsequent
    // records from this side cannot be decrypted.
    updateTrafficKeys(sideIndex);
}

void Session::constructKeyUpdate(const int8_t sideIndex, bool requestUpdate)
{
    auto record = recordPool_.acquireScoped();
    casket::ThrowIfFalse(record.get() != nullptr, "record pool exhausted");

    KeyUpdate keyUpdate(requestUpdate ? KeyUpdate::RequestUpdate::UpdateRequested
                                      : KeyUpdate::RequestUpdate::UpdateNotRequested);
    record->serializeHandshake(HandshakeMessage(std::move(keyUpdate)), sideIndex, *this);

    casket::ThrowIfFalse(addOutgoingRecord(sideIndex, record.get()), "outgoing records overflow");
    record.release();
}

void Session::fetchAlgorithms()
{
    // Don't call for unknown protocol version and cipher suite

    assert(metaInfo_.version != ProtocolVersion());
    assert(metaInfo_.cipherSuite != nullptr);

    auto isAEAD = false;
    auto cipherName = CipherSuiteGetCipherName(metaInfo_.cipherSuite);

    if (!casket::iequals(cipherName, "UNDEF"))
    {
        cipherAlg_ = CryptoManager::getInstance().fetchCipher(cipherName);
        isAEAD = CipherTraits::isAEAD(cipherAlg_);

        if (isAEAD)
        {
            recordLayer_.enableAEAD();
            recordLayer_.setTagLength(
                CipherSuiteManager::getInstance().getTagLengthByID(CipherSuiteGetID(metaInfo_.cipherSuite)));
        }

        /// Detect lengths for encryption keys and IV
        if (metaInfo_.version == ProtocolVersion::TLSv1_3)
        {
            auto keySize = CipherTraits::getKeyLength(cipherAlg_);
            keyInfo_.clientEncKey.resize(keySize);
            keyInfo_.serverEncKey.resize(keySize);

            keyInfo_.clientIV.resize(TLS13_AEAD_NONCE_SIZE);
            keyInfo_.serverIV.resize(TLS13_AEAD_NONCE_SIZE);
        }
        else
        {
            auto keySize = CipherTraits::getKeyLength(cipherAlg_);
            keyInfo_.clientEncKey.resize(keySize);
            keyInfo_.serverEncKey.resize(keySize);

            auto ivSize = CipherTraits::getIVLengthWithinKeyBlock(cipherAlg_);
            keyInfo_.clientIV.resize(ivSize);
            keyInfo_.serverIV.resize(ivSize);
        }
    }

    // TLSv1.3 uses only AEAD, so don't check for version
    if (!isAEAD)
    {
        hmacHashAlg_ = CryptoManager::getInstance().fetchDigest(CipherSuiteGetHmacDigestName(metaInfo_.cipherSuite));
    }

    handshakeHashAlg_ = CryptoManager::getInstance().fetchDigest(getHashAlgorithm());
}

void Session::updateTrafficKeys(const int8_t sideIndex)
{
    const auto digestName = HashTraits::getName(handshakeHashAlg_);

    auto& secret = (sideIndex == 0) ? keyInfo_.clientAppTrafficSecret : keyInfo_.serverAppTrafficSecret;
    auto& encKey = (sideIndex == 0) ? keyInfo_.clientEncKey : keyInfo_.serverEncKey;
    auto& iv = (sideIndex == 0) ? keyInfo_.clientIV : keyInfo_.serverIV;
    auto& cipherCtx = (sideIndex == 0) ? clientCipherCtx_ : serverCipherCtx_;

    crypto::UpdateTrafficSecret(digestName, secret);
    crypto::DeriveKey(digestName, secret, encKey);
    crypto::DeriveIV(digestName, secret, iv);

    if (sideIndex == 0)
    {
        seqnum_.resetClientSequence();
    }
    else
    {
        seqnum_.resetServerSequence();
    }
    recordLayer_.doTLSv13KeyUpdate(cipherCtx, encKey);
}

RecordPool::ScopedRecord Session::popOutgoingRecord() noexcept
{
    Record* record = nullptr;
    if (!outgoingRecords_.pop(record) || !record)
    {
        return {};
    }
    return RecordPool::ScopedRecord(record, &recordPool_);
}

bool Session::flushOne(IByteWriter& writer) noexcept
{
    if (!deferredRecord_)
    {
        deferredRecord_ = popOutgoingRecord();
        if (!deferredRecord_)
        {
            return false;
        }
    }

    std::array<std::uint8_t, TLS_HEADER_SIZE> header{};
    deferredRecord_->serializeHeader(header);

    const auto payload =
        deferredRecord_->isPlaintext() ? deferredRecord_->getPlaintext() : deferredRecord_->getCiphertext();

    if (writer.available() < header.size() + payload.size())
    {
        return false;
    }

    if (!writer.write(header) || !writer.write(payload))
    {
        return false;
    }

    deferredRecord_.release();
    return true;
}

std::size_t Session::flush(IByteWriter& writer) noexcept
{
    std::size_t n = 0;
    while (flushOne(writer))
    {
        ++n;
    }
    return n;
}

std::size_t Session::writeApplicationData(const int8_t sideIndex, nonstd::span<const uint8_t> data)
{
    const size_t offset = getWriteRecordOffset(sideIndex);
    const size_t maxChunk = MAX_PLAINTEXT_SIZE - offset - 1;

    size_t consumed = 0;
    while (consumed < data.size())
    {
        const size_t chunk = std::min(data.size() - consumed, maxChunk);

        auto record = recordPool_.acquireScoped();
        if (!record)
        {
            break;
        }

        record->serializeApplicationData(data.subspan(consumed, chunk), sideIndex, *this);

        if (!addOutgoingRecord(sideIndex, record.get()))
        {
            break;
        }

        record.release();
        consumed += chunk;
    }

    return consumed;
}

void Session::relayApplicationData(Record& record, const int8_t sideIndex)
{
    record.retagApplicationData(getWriteRecordOffset(sideIndex), sideIndex, *this);
    record.retain();

    const bool queued = addOutgoingRecord(sideIndex, &record);
    if (!queued)
    {
        recordPool_.release(&record);
    }
    casket::ThrowIfFalse(queued, "outgoing records overflow");
}

bool Session::writeAlert(const int8_t sideIndex, const Alert& alert)
{
    auto record = recordPool_.acquireScoped();
    if (!record)
    {
        return false;
    }

    record->serializeAlert(alert, sideIndex, *this);

    if (!addOutgoingRecord(sideIndex, record.get()))
    {
        return false;
    }

    record.release();
    return true;
}

} // namespace snet::tls