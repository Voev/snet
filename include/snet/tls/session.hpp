/// @file
/// @brief Declaration of the TLS session class.

#pragma once
#include <vector>
#include <memory>
#include <string>
#include <cstddef>
#include <chrono>
#include <optional>

#include <casket/types/ring_buffer.hpp>

#include <snet/crypto/secure_array.hpp>
#include <snet/crypto/signature_scheme.hpp>
#include <snet/crypto/group_params.hpp>
#include <snet/crypto/cert_manager.hpp>

#include <snet/tls/alert.hpp>
#include <snet/tls/secret_node_manager.hpp>
#include <snet/tls/client_random.hpp>
#include <snet/tls/extensions.hpp>
#include <snet/tls/record.hpp>
#include <snet/tls/types.hpp>
#include <snet/tls/record_pool.hpp>
#include <snet/tls/record_layer.hpp>
#include <snet/tls/cipher_suite.hpp>
#include <snet/tls/cipher_suite_manager.hpp>
#include <snet/tls/sequence_numbers.hpp>
#include <snet/tls/policy.hpp>
#include <snet/tls/i_byte_writer.hpp>
#include <snet/tls/session_flags.hpp>

#include <snet/tls/policy/client_hello_policy.hpp>
#include <snet/tls/msgs/client_hello.hpp>
#include <snet/tls/policy/server_hello_policy.hpp>

namespace snet::tls
{

/// @brief Class representing a TLS session.
///
/// Manages the state of a TLS connection including cryptographic parameters,
/// record processing, handshake state machine, and key scheduling. Handles
/// both TLS 1.2 and TLS 1.3 protocols.
class Session
{
public:
    /// @brief Default constructor.
    ///
    /// @param[in] recordPool Reference to record pool for memory management.
    explicit Session(RecordPool& recordPool);

    /// @brief Reset the session to initial state.
    void reset() noexcept;

    /// @brief Check if cipher state is available for a side.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    ///
    /// @return True if cipher state is available, false otherwise.
    bool getCipherState(const int8_t sideIndex) const noexcept;

    /// @brief Read and parse records from input buffer.
    ///
    /// @param[in] input Raw bytes containing TLS records.
    ///
    /// @return Number of bytes consumed from input.
    size_t readRecords(nonstd::span<const uint8_t> input);

    /// @brief Write records to output buffer.
    ///
    /// @param[in] output Buffer to write serialized records to.
    ///
    /// @return Number of bytes written to output.
    size_t writeRecords(nonstd::span<uint8_t> output);

    /// @brief Process records for a specific side.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    /// @param[in] input Raw bytes containing records to process.
    ///
    /// @return Number of bytes processed.
    size_t processRecords(const int8_t sideIndex, nonstd::span<const std::uint8_t> input);

    /// @brief Processes all pending records in the queue with a custom handler.
    ///
    /// @tparam Handler A callable type that handles individual records.
    /// @param[in] sideIndex Indicates which side's records to process (0 for client, 1 for server).
    /// @param[in] recordHandler Callback function or functor that processes each record
    ///                      Signature: void(const int8_t, Record*).
    ///
    /// @throws std::exception Propagates any exception from preprocessing, handling,
    ///                         postprocessing, or key scheduling.
    template <class Handler>
    void processPendingRecords(const int8_t sideIndex, Handler&& recordHandler)
    {
        while (!pendingRecords_.empty())
        {
            Record* record{nullptr};

            if (!pendingRecords_.pop(record))
            {
                continue;
            }

            try
            {
                preprocessRecord(sideIndex, record);

                // Capture the type before the handler: the handler may relay the
                // very same record, which rewrites and encrypts it in place.
                const RecordType recordType = record->getType();
                const HandshakeType handshakeType = record->getHandshakeType();

                // Append the original bytes to the transcript before the handler
                // mutates the record for the opposite session.
                postprocessRecord(sideIndex, record);

                recordHandler(sideIndex, record);

                keySchedule(sideIndex, false, recordType, handshakeType);
            }
            catch (const std::exception& e)
            {
                if (!record->isRetained())
                {
                    recordPool_.release(record);
                }
                throw;
            }

            if (!record->isRetained())
            {
                recordPool_.release(record);
            }
        }
    }

    /// @brief Adds a record to the outgoing queue for transmission.
    ///
    /// @param[in] sideIndex Indicates which side is sending the record (0 for client, 1 for server).
    /// @param[in] record Pointer to the record to be added (takes ownership).
    ///
    /// @return True if record was successfully added, false otherwise.
    bool addOutgoingRecord(const int8_t sideIndex, Record* record)
    {
        if (record)
        {
            postprocessRecord(sideIndex, record);

            // Capture the type before encryption: TLS 1.3 encrypt() rewrites the
            // outer record type, which would hide the Finished trigger below.
            const RecordType recordType = record->getType();
            const HandshakeType handshakeType = record->getHandshakeType();

            if (record->mustBeEncrypted())
            {
                encrypt(sideIndex, record);
            }

            keySchedule(sideIndex, true, recordType, handshakeType);

            return outgoingRecords_.push(record);
        }
        return false;
    }

    /// @brief Checks if the session can decrypt data.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    ///
    /// @return True if session can decrypt data, false otherwise.
    bool canDecrypt(const int8_t sideIndex) const noexcept;

    /// @brief Encrypt a TLS record.
    ///
    /// @param[in] sideIndex Index indicating the side (client or server).
    /// @param[in] record TLS record to encrypt.
    void encrypt(const int8_t sideIndex, Record* record);

    /// @brief Decrypt a TLS record.
    ///
    /// @param[in] sideIndex Index indicating the side (client or server).
    /// @param[in] record TLS record to decrypt.
    void decrypt(const int8_t sideIndex, Record* record);

    /// @brief Generates key material using the PRF.
    ///
    /// @param[in] secret The secret to use.
    /// @param[in] usage The usage string.
    /// @param[in] rnd1 The first random value.
    /// @param[in] rnd2 The second random value.
    /// @param[out] out The output buffer for the key material.
    void PRF(nonstd::span<const uint8_t> secret, nonstd::string_view usage, nonstd::span<const uint8_t> rnd1,
             nonstd::span<const uint8_t> rnd2, nonstd::span<uint8_t> out);

    /// @brief Generates the handshake secret using ECDHE key exchange.
    ///
    /// @param[in] publicKey The peer's public key for key agreement.
    /// @param[in] privateKey The local private key for key agreement.
    void generateHandshakeSecret(Key* publicKey, Key* privateKey);

    /// @brief Generates the master secret for TLS 1.2 and below.
    void generateMasterSecret();

    /// @brief Generates the TLS 1.3 master secret from the handshake secret.
    ///
    /// @details Derives the master secret using HKDF-Extract and HKDF-Expand
    ///          operations as specified in RFC 8446.
    void generateTLSv13MasterSecret();

    /// @brief Derives the handshake traffic secrets for encrypting handshake messages.
    ///
    /// @details Generates the client_handshake_traffic_secret and
    ///          server_handshake_traffic_secret used for encrypting handshake records.
    void generateHandshakeTrafficSecrets();

    /// @brief Derives the application traffic secrets for encrypting application data.
    ///
    /// @details Generates the client_application_traffic_secret_0 and
    ///          server_application_traffic_secret_0 used for encrypting
    ///          application data records.
    void generateApplicationTrafficSecrets();

    /// @brief Generates key material for the session.
    ///
    /// @param[in] sideIndex Index indicating the side (client or server).
    /// @param[in] encrypt True for encryption keys, false for decryption keys.
    void generateKeyMaterial(const int8_t sideIndex, bool encrypt);

    /// @brief Generates the handshake keys and initialization vectors.
    ///
    /// @param[in] encrypt True for encryption keys, false for decryption keys.
    void generateHandshakeKeyAndIv(bool encrypt);

    /// @brief Generates the application data keys and initialization vectors.
    ///
    /// @param[in] sideIndex Indicates which side's keys to generate (0 for client, 1 for server).
    /// @param[in] encrypt True for encryption keys, false for decryption keys.
    void generateApplicationKeyAndIv(const int8_t sideIndex, bool encrypt);

    /// @brief Gets the protocol version of the session.
    ///
    /// @return The protocol version.
    const ProtocolVersion& getVersion() const noexcept;

    /// @brief Gets the protocol version to use for record layer.
    ///
    /// @return The record layer protocol version (TLS 1.2 for TLS 1.3 sessions).
    ProtocolVersion getRecordVersion() const noexcept
    {
        auto version = getVersion();
        if (version == ProtocolVersion::TLSv1_3)
        {
            version = ProtocolVersion::TLSv1_2;
        }
        return version;
    }

    /// @brief Sets the secrets for the session.
    ///
    /// @param[in] secrets The secrets to set.
    void setSecrets(const SecretNode* secrets);

    /// @brief Sets the premaster secret for the session.
    ///
    /// @param[in] pms The premaster secret to set.
    void setPremasterSecret(nonstd::span<const std::uint8_t> pms);

    /// @brief Sets the server private key for the session.
    ///
    /// @param[in] key Server private key.
    void setServerKey(Key* key);

    /// @brief Sets the client private key used to answer a Certificate Request.
    ///
    /// @param[in] key Client private key.
    void setClientKey(Key* key);

    /// @brief Turns peer certificate chain verification on or off.
    ///
    /// When enabled, @c processCertificate verifies the peer certificate
    /// against the trust store built with @c addTrustedCertificate and throws
    /// on failure. Disabled by default.
    ///
    /// @param[in] enable Verification flag.
    void setCertificateVerification(bool enable) noexcept
    {
        verifyPeerCertificate_ = enable;
    }

    /// @brief Adds a trust anchor used for peer certificate verification.
    ///
    /// @param[in] cert Trusted certificate (ownership is not taken).
    void addTrustedCertificate(X509Cert* cert);

    /// @brief Checks whether peer certificate verification is enabled.
    inline bool isCertificateVerificationEnabled() const noexcept
    {
        return verifyPeerCertificate_;
    }

    /// @brief Process a Client Hello message.
    ///
    /// @param[in] clientHello The Client Hello message.
    void processClientHello(const ClientHello& clientHello);

    /// @brief Process a Server Hello message.
    ///
    /// @param[in] serverHello The Server Hello message.
    void processServerHello(const ServerHello& serverHello);

    /// @brief Process a HelloRetryRequest message (TLS 1.3).
    ///
    /// A HelloRetryRequest has the Server Hello structure and is identified
    /// by its dedicated random value. It adopts the cipher suite and version
    /// chosen by the server, records the key_share group the server selected
    /// and restarts the handshake transcript per RFC 8446 §4.4.1: the
    /// transcript becomes a synthetic message_hash message carrying the hash
    /// of the initial ClientHello, followed by the HelloRetryRequest itself.
    ///
    /// On the client side the updated ClientHello is emitted by
    /// constructClientHello(), which uses the recorded group. On the server
    /// side (a MITM relaying a HelloRetryRequest to the original client)
    /// calling this method keeps the transcript in sync with the peer.
    ///
    /// @param[in] serverHello The HelloRetryRequest parsed as a Server Hello.
    /// @param[in] hrrMessage  Full wire HelloRetryRequest message
    ///                        (handshake header + body).
    void processHelloRetryRequest(const ServerHello& serverHello, nonstd::span<const uint8_t> hrrMessage);

    /// @brief True while a HelloRetryRequest is pending.
    ///
    /// True after a HelloRetryRequest was processed until the updated
    /// Client Hello is sent (client side) or received (server side).
    inline bool isHelloRetryRequestPending() const noexcept
    {
        return helloRetryRequest_;
    }

    /// @brief Key share group selected by the server's HelloRetryRequest.
    inline crypto::GroupParams getHelloRetryRequestGroup() const noexcept
    {
        return hrrGroup_;
    }

    /// @brief Process an Encrypted Extensions message.
    ///
    /// @param[in] encryptedExtensions The Encrypted Extensions message.
    void processEncryptedExtensions(const EncryptedExtensions& encryptedExtensions);

    /// @brief Owned copy of the last received New Session Ticket message.
    ///
    /// All fields are deep copies of the wire message, so the data stays
    /// valid after the record buffer that carried it is recycled.
    struct ReceivedSessionTicket
    {
        ProtocolVersion version{};             ///< Wire format the ticket arrived in.
        std::uint32_t ticketLifetime{0};       ///< Ticket lifetime hint, seconds.
        std::uint32_t ticketAgeAdd{0};         ///< TLS 1.3 ticket age obfuscator.
        std::vector<std::uint8_t> ticketNonce; ///< TLS 1.3 nonce.
        std::vector<std::uint8_t> ticket;      ///< Opaque ticket (PSK identity in TLS 1.3).
        std::vector<std::uint8_t> extsData;    ///< Raw TLS 1.3 ticket extensions.
        std::chrono::steady_clock::time_point receivedAt{}; ///< Reception instant.
    };

    /// @brief Process a New Session Ticket message.
    ///
    /// Keeps an owned copy of the ticket; a later message replaces the
    /// previous one (TLS 1.3 servers may issue several tickets).
    ///
    /// @param[in] sessionTicket The New Session Ticket message.
    void processNewSessionTicket(const NewSessionTicket& sessionTicket);

    /// @brief Last received New Session Ticket.
    ///
    /// @return Pointer to the stored ticket, or @c nullptr when no
    ///         New Session Ticket was received yet.
    inline const ReceivedSessionTicket* getReceivedTicket() const noexcept
    {
        return receivedTicket_ ? &*receivedTicket_ : nullptr;
    }

    /// @brief Number of New Session Ticket messages received so far.
    inline std::size_t getReceivedTicketCount() const noexcept
    {
        return sessionTicketCount_;
    }


    /// @brief Process a Certificate message.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    /// @param[in] certificate The Certificate message.
    void processCertificate(const int8_t sideIndex, const Certificate& certificate);

    /// @brief Owned copy of a received Certificate Request message.
    ///
    /// All fields are deep copies of the wire message, so the data stays
    /// valid after the record buffer that carried it is recycled.
    struct ReceivedCertificateRequest
    {
        ProtocolVersion version{};             ///< Wire format the request arrived in.
        std::vector<std::uint8_t> context;     ///< TLS 1.3 certificate_request_context.
        std::vector<std::uint8_t> certTypes;   ///< TLS 1.0/1.2 certificate_types.
        std::vector<std::uint8_t> sigAlgs;     ///< TLS 1.2 supported_signature_algorithms.
        std::vector<std::uint8_t> authorities; ///< TLS 1.0/1.2 certificate_authorities.
        std::vector<std::uint8_t> extsData;    ///< TLS 1.3 request extensions.
    };

    /// @brief Process a Certificate Request message.
    ///
    /// Keeps an owned copy of the request; the client side answers it with
    /// @c constructCertificate / @c constructCertificateVerify once a client
    /// certificate and key are provided via @c setCertificate / @c setClientKey.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    /// @param[in] certRequest The Certificate Request message.
    void processCertificateRequest(const int8_t sideIndex, const CertificateRequest& certRequest);

    /// @brief Last received Certificate Request.
    ///
    /// @return Pointer to the stored request, or @c nullptr when none was
    ///         received yet.
    inline const ReceivedCertificateRequest* getCertificateRequest() const noexcept
    {
        return receivedCertRequest_ ? &*receivedCertRequest_ : nullptr;
    }

    /// @brief True when the peer asked for a client certificate.
    inline bool isCertificateRequested() const noexcept
    {
        return receivedCertRequest_.has_value();
    }

    /// @brief Process a Certificate Verify message.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    /// @param[in] certVerify The Certificate Verify message.
    void processCertificateVerify(const int8_t sideIndex, const CertificateVerify& certVerify);

    /// @brief Process a Server Key Exchange message.
    ///
    /// @param[in] keyExchange The Server Key Exchange message.
    void processServerKeyExchange(const ServerKeyExchange& keyExchange);

    /// @brief Process a Client Key Exchange message.
    ///
    /// @param[in] keyExchange The Client Key Exchange message.
    void processClientKeyExchange(const ClientKeyExchange& keyExchange);

    /// @brief Handles Finished message to create key material if necessary.
    ///
    /// @param[in] sideIndex Side index (client or server).
    /// @param[in] finished The Finished message.
    void processFinished(const int8_t sideIndex, const Finished& finished);

    /// @brief Handles KeyUpdate message to update key material if necessary.
    ///
    /// @param[in] sideIndex Side index (client or server).
    /// @param[in] keyUpdate Parsed KeyUpdate message.
    void processKeyUpdate(const int8_t sideIndex, const KeyUpdate& keyUpdate);

    /// @brief Builds and enqueues a ClientHello according to @p policy.
    ///
    /// Offers versions, cipher suites, groups and signature algorithms from
    /// @p policy, generates the ECDHE key pair and the @c client_random, and
    /// pushes the message onto the outgoing queue.
    ///
    /// @param[in] policy Client-side handshake policy.
    ///
    void constructClientHello(const ClientHelloPolicy& policy);

    /// @brief Builds and enqueues a ServerHello according to @p policy.
    ///
    /// @p policy is an already-made decision: the method validates it
    /// against the ClientHello (version/suite offered, key_share entry for
    /// the chosen group), commits it to the session, derives the TLS 1.3
    /// handshake secret, and pushes the message onto the outgoing queue.
    ///
    /// @param[in] policy Server-side decision to validate and emit.
    ///
    void constructServerHello(const ServerHelloPolicy& policy);

    /// @brief Construct a EncryptedExtensions message.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    ///
    void constructEncryptedExtensions(const int8_t sideIndex);

    /// @brief Construct a Certificate message.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    ///
    void constructCertificate(const int8_t sideIndex);

    /// @brief Construct a Certificate Verify message.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    ///
    void constructCertificateVerify(const int8_t sideIndex);

    /// @brief Construct a Server Key Exchange message.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    ///
    void constructServerKeyExchange(const int8_t sideIndex);

    /// @brief Construct a Client Key Exchange message.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    ///
    void constructClientKeyExchange(const int8_t sideIndex);

    /// @brief Construct a Server Hello Done message.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    ///
    void constructServerHelloDone(const int8_t sideIndex);

    /// @brief Construct a Finished message.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    ///
    void constructFinished(const int8_t sideIndex);

    /// @brief Construct a KeyUpdate message.
    ///
    /// @param[in]  sideIndex     0 = client, 1 = server (sender side).
    /// @param[in]  requestUpdate True to set update_requested, false for update_not_requested.
    ///
    void constructKeyUpdate(const int8_t sideIndex, bool requestUpdate);

    /// @brief Enable debug key output.
    ///
    /// @param[in] debug True to enable debug keys, false to disable.
    void setDebugKeys(const bool value)
    {
        if (value)
        {
            flags_.set(SessionBit::DebugKeys);
        }
        else
        {
            flags_.clear(SessionBit::DebugKeys);
        }
    }

    /// @brief Enable monitoring mode.
    ///
    /// @param[in] value True to enable monitoring, false to disable.
    void setMonitor(const bool value)
    {
        if (value)
        {
            flags_.set(SessionBit::Monitor);
        }
        else
        {
            flags_.clear(SessionBit::Monitor);
        }
    }

    /// @brief Fetch algorithms that are often used for operations on records.
    void fetchAlgorithms();

    /// @brief Get the hash algorithm used for handshake.
    ///
    /// @return String view of hash algorithm name.
    nonstd::string_view getHashAlgorithm() const;

    /// @brief Get client extensions.
    ///
    /// @return Const reference to client extensions.
    const Extensions& getClientExtensions() const noexcept
    {
        return clientExtensions_;
    }

    /// @brief Get the legacy protocol version offered by the client.
    ///
    /// Valid after a ClientHello was processed.
    ProtocolVersion getClientVersion() const noexcept
    {
        return clientHelloVersion_;
    }

    /// @brief Get the cipher suites offered by the client (owned copy).
    ///
    /// Valid after a ClientHello was processed.
    const CipherSuiteList<ClientHello::kMaxSuites>& getClientSuites() const noexcept
    {
        return clientSuites_;
    }

    /// @brief Get the session ID offered by the client (owned copy).
    ///
    /// Valid after a ClientHello was processed.
    nonstd::span<const uint8_t> getClientSessionId() const noexcept
    {
        return {clientSessionId_.data(), clientSessionIdLen_};
    }

    /// @brief Get server extensions.
    ///
    /// @return Const reference to server extensions.
    const Extensions& getServerExtensions() const noexcept
    {
        return serverExtensions_;
    }

    /// @brief Get encrypted extensions.
    ///
    /// @return Const reference to encrypted extensions.
    const Extensions& getEncryptedExtensions() const noexcept
    {
        return serverEncExtensions_;
    }

    /// @brief Set the protocol version.
    ///
    /// @param[in] version Protocol version to set.
    inline void setVersion(const ProtocolVersion& version) noexcept
    {
        metaInfo_.version = version;
    }

    /// @brief Set peer's public key.
    ///
    /// @param[in] key Peer's public key.
    void setPublicPeerKey(crypto::KeyPtr key)
    {
        peerPublicKey_ = std::move(key);
    }

    /// @brief Set ephemeral private key for key exchange.
    ///
    /// @param[in] key Ephemeral private key.
    void setEphemeralPrivateKey(crypto::KeyPtr key)
    {
        ephemeralPrivateKey_ = std::move(key);
    }

    /// @brief Get server certificate.
    ///
    /// @return Pointer to server certificate.
    X509Cert* getServerCert() const noexcept
    {
        return serverCert_.get();
    }

    /// @brief Get the current transcript hash.
    ///
    /// @param[out] buffer Buffer to store the hash.
    ///
    /// @return Span containing the transcript hash.
    inline nonstd::span<const uint8_t> getTranscriptHash(nonstd::span<uint8_t> buffer)
    {
        crypto::HashTraits::hashInit(hashCtx_, handshakeHashAlg_);
        crypto::HashTraits::hashUpdate(hashCtx_, handshakeBuffer_);
        return crypto::HashTraits::hashFinal(hashCtx_, buffer);
    }

    /// @brief Post-process a record after handling.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    /// @param[in] record Record to post-process.
    void postprocessRecord(const int8_t sideIndex, Record* record);

    /// @brief Update key schedule based on record.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    /// @param[in] encrypt True if encrypting, false if decrypting.
    /// @param[in] recordType Record type captured before (de)serialization.
    /// @param[in] handshakeType Handshake type captured before (de)serialization.
    void keySchedule(const int8_t sideIndex, bool encrypt, RecordType recordType, HandshakeType handshakeType);

    /// @brief Set certificate for a side.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    /// @param[in] cert Certificate to set.
    void setCertificate(const int8_t sideIndex, crypto::X509CertPtr cert)
    {
        if (sideIndex == 0)
        {
            clientCert_ = std::move(cert);
        }
        else
        {
            serverCert_ = std::move(cert);
        }
    }

    /// @brief Get session metadata information.
    ///
    /// @return Const reference to metadata.
    inline const MetaInfo& getInfo() const noexcept
    {
        return metaInfo_;
    }

    /// @brief Get write record offset for a side.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    ///
    /// @return Write offset in bytes.
    inline size_t getWriteRecordOffset(const int8_t sideIndex) const
    {
        if (canDecrypt(sideIndex) && metaInfo_.version <= ProtocolVersion::TLSv1_2)
        {
            auto& ctx = (sideIndex == 0 ? clientCipherCtx_ : serverCipherCtx_);
            auto cipher = EVP_CIPHER_CTX_cipher(ctx);
            return crypto::CipherTraits::getExplicitNonceLength(cipher);
        }
        return 0;
    }

    std::size_t flush(IByteWriter& writer) noexcept;

    bool flushOne(IByteWriter& writer) noexcept;

    /// @brief Queue application data for sending on a side.
    ///
    /// Splits the input into records not exceeding the TLS plaintext limit,
    /// encrypts them when keys are available and queues them for @c flush.
    ///
    /// @param[in] sideIndex Side sending the data (0 for client, 1 for server).
    /// @param[in] data Plaintext bytes to send.
    ///
    /// @return Number of bytes accepted (equals @c data.size() on success).
    std::size_t writeApplicationData(const int8_t sideIndex, nonstd::span<const uint8_t> data);

    /// @brief Re-encrypt an already decrypted record for this session side
    ///        and queue it for @c flush without copying the payload into a
    ///        fresh record.
    ///
    /// The record is retagged in place (@c Record::retagApplicationData),
    /// retained (@c Record::retain) so the source session's
    /// @c processPendingRecords skips releasing it, and released back to
    /// the shared pool once @c flush writes it out.
    ///
    /// @param[in] record Decrypted application-data record from the peer
    ///                   side of the same pool.
    /// @param[in] sideIndex Side of this session that sends the data.
    ///
    /// @throws std::exception when the record does not fit or the outgoing
    ///                        queue is full.
    void relayApplicationData(Record& record, const int8_t sideIndex);

    /// @brief Queue an alert message for sending on a side.
    ///
    /// Serializes the alert into a single record, encrypts it when keys
    /// are available and queues it for @c flush.
    ///
    /// @param[in] sideIndex Side sending the alert (0 for client, 1 for server).
    /// @param[in] alert Alert message to send (must be valid).
    ///
    /// @return true if the record was queued, false otherwise.
    bool writeAlert(const int8_t sideIndex, const Alert& alert);

    /// @brief Get the last alert message received from the peer.
    ///
    /// Updated by @c processPendingRecords for every successfully parsed
    /// alert record on either side.
    ///
    /// @return Last received alert; @c Alert::isValid() is false if none
    ///         was received yet.
    inline const Alert& getPeerAlert() const noexcept
    {
        return peerAlert_;
    }

private:
    /// @brief Verify the peer certificate of @p sideIndex against the trust store.
    ///
    /// @throws on verification failure or missing configuration.
    void verifyPeerCertificate(const int8_t sideIndex);

    /// @brief Append handshake bytes to the transcript buffer.
    ///
    /// Reserves a one-shot capacity on first use so a full handshake does
    /// not repeatedly reallocate the transcript.
    ///
    /// @param[in] data Handshake message bytes to append.
    void appendTranscript(nonstd::span<const uint8_t> data);

    /// @brief Pre-process a record before handling.
    ///
    /// @param[in] sideIndex Side index (0 for client, 1 for server).
    /// @param[in] record Record to pre-process.
    void preprocessRecord(const int8_t sideIndex, Record* record);

    /// @brief Advances the traffic secret ("traffic upd"), re-derives key and IV,
    ///        resets the sequence number and reinitializes the cipher context.
    /// @param[in]     sideIndex 0 = client, 1 = server.
    void updateTrafficKeys(std::int8_t sideIndex);

    RecordPool::ScopedRecord popOutgoingRecord() noexcept;

private:
    RecordPool& recordPool_;                            ///< Record pool for memory management.
    Record* readingRecord_ = nullptr;                   ///< Current reading record.
    casket::RingBuffer<Record*> pendingRecords_;        ///< Incoming records queue.
    casket::RingBuffer<Record*> outgoingRecords_;       ///< Outgoing records queue.
    RecordPool::ScopedRecord deferredRecord_;           ///< Deferred outfoing record.
    RecordLayer recordLayer_;                           ///< Record layer handler.
    Alert peerAlert_;                                   ///< Last alert received from the peer.
    std::vector<uint8_t> handshakeBuffer_;              ///< Buffer for handshake messages.
    crypto::HashCtxPtr hashCtx_;                        ///< Hash context.
    crypto::HashAlg handshakeHashAlg_ = nullptr;        ///< Hash algorithm for handshake.
    crypto::HashAlg hmacHashAlg_ = nullptr;             ///< Hash algorithm for HMAC.
    crypto::CipherAlg cipherAlg_ = nullptr;             ///< Cipher algorithm.
    crypto::MacCtxPtr hmacCtx_;                         ///< HMAC context.
    crypto::CipherCtxPtr clientCipherCtx_;              ///< Client cipher context.
    crypto::CipherCtxPtr serverCipherCtx_;              ///< Server cipher context.
    crypto::X509CertPtr clientCert_;                    ///< Client certificate.
    crypto::X509CertPtr serverCert_;                    ///< Server certificate.
    crypto::KeyPtr serverKey_;                          ///< Server private key.
    crypto::KeyPtr clientKey_;                          ///< Client private key (for client auth).
    crypto::GroupParams sharedGroupParams_;             ///< Shared group parameters.
    crypto::GroupParams hrrGroup_{};                    ///< Key share group selected by HelloRetryRequest.
    bool helloRetryRequest_{false};                     ///< HelloRetryRequest processed, updated ClientHello pending.
    crypto::KeyPtr ephemeralPrivateKey_;                ///< Ephemeral private key.
    crypto::KeyPtr peerPublicKey_;                      ///< Peer's public key.
    std::vector<uint8_t> dhPrime_;                      ///< DH prime sent by server (TLS 1.2 DHE).
    std::vector<uint8_t> dhGenerator_;                  ///< DH generator sent by server (TLS 1.2 DHE).
    MetaInfo metaInfo_;                                 ///< Session metadata.
    std::vector<uint8_t> PMS_;                          ///< Pre-master secret.
    SecretNode keyInfo_;                                ///< Key information.
    std::array<uint8_t, TLS_RANDOM_SIZE> clientRandom_; ///< Client random value.
    std::array<uint8_t, TLS_RANDOM_SIZE> serverRandom_; ///< Server random value.
    Extensions clientExtensions_;                       ///< Client extensions.
    ProtocolVersion clientHelloVersion_{};              ///< Legacy version from the processed ClientHello.
    CipherSuiteList<ClientHello::kMaxSuites> clientSuites_; ///< Cipher suites from the processed ClientHello.
    std::array<uint8_t, 32> clientSessionId_{};         ///< Session ID from the processed ClientHello.
    std::size_t clientSessionIdLen_{0};                 ///< Session ID length from the processed ClientHello.
    Extensions serverExtensions_;                       ///< Server extensions.
    Extensions serverEncExtensions_;                    ///< Encrypted extensions.
    SequenceNumbers seqnum_;                            ///< Sequence numbers.
    SessionFlags flags_;                                ///< Session flags.
    std::optional<ReceivedSessionTicket> receivedTicket_; ///< Last New Session Ticket.
    std::size_t sessionTicketCount_{0};                 ///< New Session Tickets received.
    std::optional<ReceivedCertificateRequest> receivedCertRequest_; ///< Last Certificate Request.
    std::optional<crypto::CertManager> trustStore_;     ///< Trust anchors for verification.
    bool verifyPeerCertificate_{false};                 ///< Chain verification flag.
    std::vector<crypto::X509CertPtr> peerChain_;        ///< Owned peer intermediates.
};

} // namespace snet::tls