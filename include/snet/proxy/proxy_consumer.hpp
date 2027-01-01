#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <string>

#include <snet/session/session_manager.hpp>
#include <snet/tcp/tcp_receive_handler.hpp>
#include <snet/tcp/tcp_stream.hpp>
#include <snet/tcp/tcp_transmit_handler.hpp>

#include <snet/crypto/cert.hpp>
#include <snet/crypto/rsa_asymm_key.hpp>

#include <snet/pki/cert_cache.hpp>

#include <snet/tls/exts/server_name_indication.hpp>
#include <snet/tls/extensions.hpp>
#include <snet/tls/msgs/handshake_message.hpp>

#include <casket/nonstd/span.hpp>

#include <snet/proxy/proxy_context.hpp>
#include <snet/proxy/decision_engine.hpp>
#include <snet/proxy/proxy_acceptor.hpp>

#include <snet/probe/tcp_byte_writer.hpp>

#include <casket/log/log.hpp>

namespace snet::proxy
{

/// Split-proxy consumer.
///
/// Pair lifecycle:
///   1. Waiting — client TCP established, ClientHello not yet received.
///   2. ClientHello arrives → parsed exactly once by pair.clientTls
///      (server role), fed straight from the receive ring without
///      consuming it; SNI is taken from the session's extensions and
///      the decision engine is started.
///   3. While Probing — downstream does not relay any bytes; they keep
///      accumulating in the receive ring.
///   4. Decision Bypass:
///        - open upstream;
///        - splice the ring as-is (the ORIGINAL ClientHello included);
///        - then raw splice.
///   5. Decision Mitm:
///        - open upstream;
///        - build our own ClientHello to the server via serverTls;
///        - build our own ServerHello to the client via clientTls;
///        - then TLS termination.
///   6. Decision Block — RST, close.
template <typename SessionManagerType>
class ProxyConsumer final : public snet::tcp::IStreamConsumer<SessionManagerType>
{
public:
    using Session = typename SessionManagerType::Session;                      ///< Session type of the manager.
    using TcpConnection = snet::tcp::TcpConnection;                            ///< TCP connection type.
    using RxStreamReader = snet::tcp::RxStreamReader;                          ///< Reader over a connection rxRing.
    using TransmitHandler = snet::tcp::TcpTransmitHandler<SessionManagerType>; ///< Transmit handler type.
    using Acceptor = ProxyAcceptor<SessionManagerType>;                        ///< Upstream opener.
    using TlsSession = snet::tls::Session;                                     ///< TLS session type used for MITM.

    /// @param[in] mgr       Session manager owning contexts and sessions.
    /// @param[in] tx        Transmit handler used to pump outgoing packets.
    /// @param[in] engine    Decision engine resolving SNI to a verdict.
    /// @param[in] acceptor  Acceptor used to open the upstream connection.
    /// @param[in] certCache PKI cert cache for MITM forging (nullable —
    ///                      Mitm decisions downgrade to Bypass without it).
    /// @param[in] certPolicy Certificate name (policy) the cache asks the
    ///                       PKI manager to resign with.
    ProxyConsumer(SessionManagerType* mgr,
                  TransmitHandler* tx,
                  TlsDecisionEngine* engine,
                  Acceptor* acceptor,
                  pki::CertCache* certCache = nullptr,
                  std::string certPolicy = {})
        : mgr_(mgr)
        , tx_(tx)
        , engine_(engine)
        , acceptor_(acceptor)
        , certCache_(certCache)
        , certPolicy_(std::move(certPolicy))
    {
    }

    /// Handle stream data arriving on a pair session.
    ///
    /// Dispatches on the pair phase: parses ClientHello in Waiting,
    /// keeps buffering in Probing, raw-splices in Splice, terminates
    /// TLS in Mitm, and drains in Closed.
    ///
    /// @param[in] session Session the data arrived on.
    /// @param[in] side    Stream side (unused).
    /// @param[in] reader  Reader over the available stream bytes.
    void onStreamData(Session* session, int8_t /*side*/, snet::tcp::IStreamReader& reader) override
    {

        auto* ctx = mgr_->template getContext<ProxyContext>(session);
        if (!ctx || !ctx->pair)
            return;

        auto& pair = *ctx->pair;
        CSK_LOG_DEBUG("onStreamData: pair=%p", static_cast<void*>(&pair));

        switch (pair.phase)
        {
        case PairPhase::Waiting:
            handleWaiting(session, *ctx, pair, reader);
            break;

        case PairPhase::Probing:
            // Keep the bytes in the receive ring while the probe is in
            // flight: the client may retransmit the ClientHello or start
            // sending early data. Everything is consumed after the
            // decision — spliced as-is on Bypass, fed to the MITM
            // sessions on Mitm.
            break;
        case PairPhase::Splice:
            forwardRaw(session, *ctx, pair, reader);
            break;

        case PairPhase::Mitm:
            forwardMitm(session, *ctx, pair, reader);
            break;

        case PairPhase::Closed:
            reader.consume(reader.available());
            break;
        }
    }

    /// Handle stream close on a pair session.
    ///
    /// Marks the pair Closed, closes the peer session, and prints a summary.
    ///
    /// @param[in] session Session that closed.
    /// @param[in] side    Stream side (unused).
    /// @param[in] reason  Close reason (unused).
    void onStreamClose(Session* session, int8_t /*side*/, int /*reason*/) override
    {
        auto* ctx = mgr_->template getContext<ProxyContext>(session);
        if (!ctx || !ctx->pair)
            return;

        auto& pair = *ctx->pair;

        // Already torn down by closePair() (alert/relay error) — the peer
        // FIN is just an echo, do not close twice and do not re-print.
        if (pair.phase == PairPhase::Closed)
        {
            if (ctx->isDownstream)
                pair.downstreamClosed = true;
            else
                pair.upstreamClosed = true;
            return;
        }

        pair.phase = PairPhase::Closed;

        // Close the peer session.
        const uint32_t otherKey = ctx->isDownstream ? pair.upstreamKey : pair.downstreamKey;
        closeOther(otherKey);

        printSummary(pair);
    }

    /// Handle a stream gap (missing bytes).
    ///
    /// @param[in] missingBytes Number of missing bytes.
    void onStreamGap(Session*, int8_t, uint32_t missingBytes) override
    {
        CSK_LOG_WARNING("proxy: gap %u bytes", missingBytes);
    }

private:
    /// Waiting phase: parse the ClientHello exactly once.
    /// Feed the receive ring into pair.clientTls (server role) without
    /// consuming it — the bytes stay in the ring for the post-decision
    /// splice — and take the SNI from the session's parsed extensions.
    ///
    /// @param[in] session Pair session (unused).
    /// @param[in] ctx     Session context.
    /// @param[in] pair    Pair state.
    /// @param[in] reader  Reader over available bytes.
    void handleWaiting(Session* session, ProxyContext& ctx, ProxyPair& pair, snet::tcp::IStreamReader& reader)
    {
        (void)session;

        if (!ctx.isDownstream)
            return;

        while (!ctx.clientHelloParsed)
        {
            if (!pair.clientTls)
            {
                pair.clientTls = std::make_unique<TlsSession>(pair.pool);
                pair.clientTls->setMonitor(false);
            }

            auto span = reader.peek();
            if (span.size() <= ctx.tlsFedBytes)
                return; // ClientHello not complete yet — bytes stay in the ring

            try
            {
                ctx.tlsFedBytes += pair.clientTls->readRecords(span.subspan(ctx.tlsFedBytes));
                pair.clientTls->processPendingRecords(
                    0,
                    [&ctx](int8_t, tls::Record* record)
                    {
                        if (record->getType() == tls::RecordType::Handshake &&
                            record->getHandshakeType() == tls::HandshakeType::ClientHelloCode)
                            ctx.clientHelloParsed = true;
                    });
            }
            catch (const std::exception& e)
            {
                CSK_LOG_ERROR("proxy: malformed ClientHello: %s", e.what());
                closePair(pair);
                return;
            }
        }

        if (const auto* sni = pair.clientTls->getClientExtensions().get<tls::ServerNameIndicator>())
            pair.clientSni = std::string(sni->getHostname());

        if (pair.clientSni.empty())
            CSK_LOG_DEBUG("Proxy: no SNI — probing server address, name will be taken from certificate CN");
        else
            CSK_LOG_DEBUG("Proxy: SNI=%s", pair.clientSni.c_str());

        pair.phase = PairPhase::Probing;

        // Resolve the session by key on callback: the downstream connection
        // may be gone by the time the probe completes.
        const uint32_t downstreamKey = pair.downstreamKey;
        engine_->request(pair.clientSni,
                         pair.serverIP,
                         pair.serverPort,
                         pair.downstreamKey,
                         [this, downstreamKey](InspectionDecision d, const CertStack* chain)
                         {
                             onDecision(downstreamKey, d, chain);
                         });
    }

    /// Decision received. Apply it.
    /// Apply a decision: Bypass → splice ring (ClientHello included);
    /// Mitm → forge material + open upstream + start MITM; Block → RST.
    /// A Mitm verdict without CA material downgrades to Bypass.
    ///
    /// @param[in] downstreamKey Key of the downstream session.
    /// @param[in] d             Decision to apply.
    /// @param[in] chain         Probed certificate chain (may be null).
    void onDecision(uint32_t downstreamKey, InspectionDecision d, const CertStack* chain)
    {
        auto* session = mgr_->find(downstreamKey);
        if (!session)
            return; // downstream is gone

        auto* ctx = mgr_->template getContext<ProxyContext>(session);
        if (!ctx || !ctx->pair)
            return;
        auto& pair = *ctx->pair;

        // Late callback for an already closed pair — nothing to do.
        if (pair.phase == PairPhase::Closed)
            return;

        // No-SNI connections: the engine resolved the name from the leaf CN.
        if (pair.clientSni.empty() && chain && sk_X509_num(chain) > 0)
            pair.clientSni = crypto::Cert::commonName(sk_X509_value(chain, 0));

        if (d == InspectionDecision::Mitm && !ensureMitmMaterial(pair, chain))
        {
            CSK_LOG_WARNING("proxy: MITM material unavailable for %s — downgrading to Bypass",
                            pair.clientSni.c_str());
            d = InspectionDecision::Bypass;
        }

        pair.decision = d;

        switch (d)
        {
        case InspectionDecision::Bypass:
        {
            acceptor_->openUpstream(session);
            pair.phase = PairPhase::Splice;
            // The ClientHello is still in the receive ring unconsumed;
            // the throwaway parser session is no longer needed.
            pair.clientTls.reset();
            drainRing(session, *ctx, pair);
            break;
        }
        case InspectionDecision::Mitm:
            acceptor_->openUpstream(session);
            pair.phase = PairPhase::Mitm;
            startMitm(session, *ctx, pair);
            if (pair.phase == PairPhase::Mitm)
                drainRing(session, *ctx, pair);
            break;

        case InspectionDecision::Block:
            pair.phase = PairPhase::Closed;
            blockFlow(session, *ctx, pair);
            break;
        }
    }

    /// Prepare MITM certificate material for the pair via the PKI cert
    /// cache (L1/L2, keyed by origin-certificate fingerprint; signing is
    /// done by the PKI manager over a unix socket).
    ///
    /// The leaf key is generated once for the whole proxy lifetime. The
    /// cache lookup itself is cheap; on a miss it only schedules async
    /// enrichment and returns null — such connections downgrade to
    /// Bypass until the entry is warm. The pair holds an owning handle
    /// (up-ref), so cache eviction cannot dangle it.
    ///
    /// @param[in]  pair   Pair state (forgedKey/forgedCert on success).
    /// @param[in]  chain  Probed origin certificate chain.
    /// @return true when pair.forgedKey/forgedCert are usable.
    bool ensureMitmMaterial(ProxyPair& pair, const CertStack* chain)
    {
        if (!certCache_ || !chain || sk_X509_num(chain) == 0)
            return false;

        try
        {
            if (!mitmLeafKey_)
                mitmLeafKey_ = crypto::RsaAsymmKey::generate(2048);

            auto forged = certCache_->getBlocking(sk_X509_value(chain, 0), certPolicy_, mitmLeafKey_.get(),
                    std::chrono::milliseconds(1000));
            if (!forged)
                return false; // cache miss — async enrichment started, Bypass for now

            pair.forgedKey = mitmLeafKey_.get();
            pair.forgedCert = std::move(forged);
            return true;
        }
        catch (const std::exception& e)
        {
            CSK_LOG_ERROR("proxy: MITM material failed for %s: %s", pair.clientSni.c_str(), e.what());
            return false;
        }
    }

    /// Mitm decision: terminate TLS with forged certificate.
    /// pair.clientTls already exists and has processed the ClientHello —
    /// give it the forged key/cert, create serverTls and rebuild the
    /// upstream ClientHello from clientTls' owned snapshot of the original.
    ///
    /// @param[in] session Downstream pair session (unused).
    /// @param[in] ctx     Downstream session context (unused).
    /// @param[in] pair    Pair state.
    void startMitm(Session* session, ProxyContext& ctx, ProxyPair& pair)
    {
        (void)session;
        (void)ctx;

        if (!pair.forgedKey || !pair.forgedCert)
        {
            CSK_LOG_ERROR("proxy: MITM started without forged material for %s", pair.clientSni.c_str());
            closePair(pair);
            return;
        }

        if (!pair.clientTls)
        {
            CSK_LOG_ERROR("proxy: MITM started without a parsed ClientHello for %s", pair.clientSni.c_str());
            closePair(pair);
            return;
        }

        try
        {
            pair.clientTls->setServerKey(pair.forgedKey);
            pair.clientTls->setCertificate(1, crypto::Cert::shallowCopy(pair.forgedCert.get()));

            pair.serverTls = std::make_unique<TlsSession>(pair.pool);
            pair.serverTls->setMonitor(false);

            std::array<tls::ProtocolVersion, 5> versionsBuf;
            pair.serverTls->constructClientHello(tls::ClientHelloPolicy::make(*pair.clientTls, versionsBuf));

            flushMitm(pair);

            CSK_LOG_INFO("proxy: MITM started for %s", pair.clientSni.c_str());
        }
        catch (const std::exception& e)
        {
            CSK_LOG_ERROR("proxy: MITM start failed for %s: %s", pair.clientSni.c_str(), e.what());
            closePair(pair);
        }
    }

    /// Bypass: relay bytes as-is.
    /// Move bytes from the reader into the peer connection's txRing
    /// without any modification.
    ///
    /// @param[in] session Pair session (unused).
    /// @param[in] ctx     Session context.
    /// @param[in] pair    Pair state (byte counters updated).
    /// @param[in] reader  Reader over available bytes.
    void forwardRaw(Session* session, ProxyContext& ctx, ProxyPair& pair, snet::tcp::IStreamReader& reader)
    {
        (void)session;

        // Determine the destination session.
        const uint32_t dstKey = ctx.isDownstream ? pair.upstreamKey : pair.downstreamKey;
        auto* dstSession = mgr_->find(dstKey);
        if (!dstSession)
            return;

        auto* dstConn = mgr_->template getContext<TcpConnection>(dstSession);
        if (!dstConn || dstConn->closed || !dstConn->txRing)
            return;

        while (reader.available() > 0)
        {
            const size_t free = dstConn->txRing->freeSpace();
            if (free == 0)
                break;

            auto stream = reader.peek();
            if (stream.empty())
                break;

            const size_t chunk = std::min(stream.size(), free);
            const size_t written = dstConn->txRing->write(stream.data(), chunk);
            reader.consume(written);

            if (ctx.isDownstream)
                pair.bytesToServer += written;
            else
                pair.bytesToClient += written;

            if (written < chunk)
                break;
        }

        if (tx_)
            tx_->pump(dstSession);
    }

    /// MITM: decrypt, relay, re-encrypt.
    /// Feed the reader into the TLS session facing the incoming side,
    /// mirror handshake records onto the opposite TLS session, forward
    /// decrypted application data, and flush outgoing records of both
    /// sessions to their connections.
    ///
    /// @param[in] session Pair session.
    /// @param[in] ctx     Session context.
    /// @param[in] pair    Pair state (byte counters updated).
    /// @param[in] reader  Reader over available bytes.
    void forwardMitm(Session* session, ProxyContext& ctx, ProxyPair& pair, snet::tcp::IStreamReader& reader)
    {
        (void)session;

        const bool fromClient = ctx.isDownstream;

        // The ClientHello bytes fed to clientTls while waiting for the
        // decision were never consumed from the ring — drop that prefix.
        if (fromClient && ctx.tlsFedBytes > 0)
        {
            const size_t drop = std::min(reader.peek().size(), ctx.tlsFedBytes);
            reader.consume(drop);
            ctx.tlsFedBytes -= drop;
        }

        while (reader.available() > 0)
        {
            auto stream = reader.peek();
            if (stream.empty())
                break;

            size_t consumed = 0;
            if (!relayMitmBytes(pair, fromClient, stream, consumed))
            {
                // Fatal TLS error: push any queued close_notify out, then
                // tear the pair down.
                closePair(pair);
                return;
            }

            if (consumed == 0)
                break; // incomplete TLS record — wait for more bytes

            reader.consume(consumed);

            if (fromClient)
                pair.bytesToServer += consumed;
            else
                pair.bytesToClient += consumed;
        }

        flushMitm(pair);

        // close_notify / fatal alert was mirrored: flush it out first,
        // only then close both TCP connections.
        if (pair.tlsCloseRequested)
            closePair(pair);
    }

    /// Feed raw TLS bytes from one side into its TLS session.
    /// Parses records with the session facing the incoming side and hands
    /// each fully assembled record to the mirroring handler.
    ///
    /// @param[in]     pair       Pair state.
    /// @param[in]     fromClient True when bytes came from the client side.
    /// @param[in]     data       Raw TLS bytes available.
    /// @param[out]    consumed   Number of bytes taken by the parser.
    /// @return false on a fatal TLS error (the pair must be closed).
    bool relayMitmBytes(ProxyPair& pair, bool fromClient, nonstd::span<const uint8_t> data, size_t& consumed)
    {
        consumed = 0;

        TlsSession& src = fromClient ? *pair.clientTls : *pair.serverTls;

        try
        {
            consumed = src.readRecords(data);

            src.processPendingRecords(fromClient ? 0 : 1,
                                      [this, &pair, fromClient](int8_t sideIndex, tls::Record* record)
                                      {
                                          handleMitmRecord(pair, fromClient, sideIndex, record);
                                      });
            return true;
        }
        catch (const std::exception& e)
        {
            CSK_LOG_ERROR("proxy: MITM relay failed (%s): %s",
                          fromClient ? "client" : "server",
                          e.what());
            return false;
        }
    }

    /// Mirror one assembled TLS record onto the opposite TLS session.
    ///
    /// Handshake records are re-constructed (re-signed) by the opposite
    /// session; change-cipher-spec records are re-serialized; application
    /// data is forwarded as plaintext once both handshakes completed.
    ///
    /// @param[in] pair      Pair state.
    /// @param[in] fromClient True when the record came from the client side.
    /// @param[in] sideIndex Side index reported by the source session.
    /// @param[in] record    Assembled record from the source session.
    void handleMitmRecord(ProxyPair& pair, bool fromClient, int8_t sideIndex, tls::Record* record)
    {
        (void)sideIndex;

        TlsSession& src = fromClient ? *pair.clientTls : *pair.serverTls;
        TlsSession& dst = fromClient ? *pair.serverTls : *pair.clientTls;
        const int8_t dstSide = fromClient ? 0 : 1;

        if (record->getType() == tls::RecordType::Handshake)
        {
            switch (record->getHandshakeType())
            {
            case tls::HandshakeType::ClientHelloCode:
            {
                std::array<tls::ProtocolVersion, 5> versionsBuf;
                auto policy = tls::ClientHelloPolicy::make(src, versionsBuf);

                dst.constructClientHello(policy);
                break;
            }
            case tls::HandshakeType::ServerHelloCode:
            {
                tls::ServerHello serverHello = record->getHandshake<tls::ServerHello>();

                if (serverHello.isHelloRetryRequest)
                {
                    // Keep the client-facing session's transcript in sync with
                    // the real client (RFC 8446 §4.4.1) and forward the
                    // HelloRetryRequest unchanged.
                    dst.processHelloRetryRequest(serverHello, record->getPlaintextOffset());

                    record->serializeHandshake(tls::HandshakeMessage(std::move(serverHello)), dstSide, dst);
                    record->retain();

                    if (!dst.addOutgoingRecord(dstSide, record))
                    {
                        CSK_LOG_ERROR("proxy: MITM outgoing records overflow");
                        pair.pool.release(record);
                    }
                    break;
                }

                auto policy = tls::ServerHelloPolicy::make(serverHello, src);
                dst.constructServerHello(policy);
                break;
            }
            case tls::HandshakeType::EncryptedExtensionsCode:
            {
                tls::EncryptedExtensions encryptedExtensions =
                    record->getHandshake<tls::EncryptedExtensions>();

                dst.processEncryptedExtensions(encryptedExtensions);

                // The parsed message owns its data; re-serialize it into the
                // same record buffer and hand the record to the destination
                // session instead of acquiring a second one from the pool.
                record->serializeHandshake(tls::HandshakeMessage(std::move(encryptedExtensions)), dstSide, dst);
                record->retain();

                if (!dst.addOutgoingRecord(dstSide, record))
                {
                    CSK_LOG_ERROR("proxy: MITM outgoing records overflow");
                    pair.pool.release(record);
                }
                break;
            }
            case tls::HandshakeType::CertificateCode:
                dst.constructCertificate(dstSide);
                break;
            case tls::HandshakeType::CertificateVerifyCode:
                dst.constructCertificateVerify(dstSide);
                break;
            case tls::HandshakeType::ServerKeyExchangeCode:
                dst.constructServerKeyExchange(dstSide);
                break;
            case tls::HandshakeType::ServerHelloDoneCode:
                dst.constructServerHelloDone(dstSide);
                break;
            case tls::HandshakeType::ClientKeyExchangeCode:
                dst.constructClientKeyExchange(dstSide);
                break;
            case tls::HandshakeType::FinishedCode:
            {
                dst.constructFinished(dstSide);

                // The server's Finished completes the relay: from now on
                // both handshakes are established and app data may flow.
                if (!fromClient)
                    pair.mitmHandshakeDone = true;
                break;
            }
            case tls::HandshakeType::KeyUpdateCode:
                dst.constructKeyUpdate(dstSide, false);
                break;
            default:
                // NewSessionTicket and others are not relayed.
                break;
            }
        }
        else if (record->getType() == tls::RecordType::ChangeCipherSpec)
        {
            // Re-serialize into the source record and move it to the
            // destination queue; no second pool record is needed.
            record->serializeChangeCipherSpec(dst.getRecordVersion());
            record->retain();

            if (!dst.addOutgoingRecord(dstSide, record))
            {
                CSK_LOG_ERROR("proxy: MITM outgoing records overflow");
                pair.pool.release(record);
            }
        }
        else if (record->getType() == tls::RecordType::ApplicationData)
        {
            if (!pair.mitmHandshakeDone)
            {
                CSK_LOG_WARNING("proxy: MITM application data before handshake completed — dropped");
                return;
            }

            // Re-encrypt the already decrypted payload in place and queue
            // the same record for the opposite side (no extra copy).
            dst.relayApplicationData(*record, dstSide);
        }
        else if (record->getType() == tls::RecordType::Alert)
        {
            const tls::Alert alert = record->deserializeAlert();

            CSK_LOG_DEBUG("proxy: MITM alert from %s: description=%d fatal=%d",
                          fromClient ? "client" : "server",
                          static_cast<int>(alert.description()),
                          alert.isFatal() ? 1 : 0);

            // Mirror the alert to the opposite side as-is, reusing the
            // record buffer (the parsed alert owns its two bytes).
            record->serializeAlert(alert, dstSide, dst);
            record->retain();

            if (!dst.addOutgoingRecord(dstSide, record))
            {
                CSK_LOG_ERROR("proxy: MITM alert could not be queued");
                pair.pool.release(record);
            }

            // close_notify or a fatal alert ends the TLS connection:
            // remember it so forwardMitm() flushes the alert out and
            // closes both TCP connections afterwards.
            if (alert.isFatal() || alert.description() == tls::Alert::CloseNotify)
                pair.tlsCloseRequested = true;
        }
    }

    /// Flush outgoing records of both MITM TLS sessions to their peers.
    /// serverTls is only flushed once the upstream TCP is established —
    /// until then its ClientHello stays queued in the session.
    ///
    /// @param[in] pair Pair state.
    void flushMitm(ProxyPair& pair)
    {
        if (pair.clientTls)
            flushMitmSide(pair, pair.downstreamKey, *pair.clientTls);

        if (pair.serverTls && pair.upstreamEstablished)
            flushMitmSide(pair, pair.upstreamKey, *pair.serverTls);
    }

    /// Flush one TLS session into its connection's transmit ring.
    ///
    /// @param[in] pair  Pair state (unused).
    /// @param[in] key   Session key of the destination connection.
    /// @param[in] tls   TLS session holding queued outgoing records.
    void flushMitmSide(ProxyPair& pair, uint32_t key, TlsSession& tls)
    {
        (void)pair;

        auto* dstSession = mgr_->find(key);
        if (!dstSession)
            return;

        auto* dstConn = mgr_->template getContext<TcpConnection>(dstSession);
        if (!dstConn || dstConn->closed || !dstConn->txRing)
            return;

        snet::probe::TcpByteWriter<SessionManagerType> writer(*tx_, dstSession);
        const size_t flushed = tls.flush(writer);

        if (flushed > 0 && tx_)
            tx_->pump(dstSession);
    }

    /// Tear the pair down cleanly.
    /// Flushes any queued TLS records first (so a mirrored close_notify
    /// actually reaches the peers), then closes both TCP connections and
    /// prints the summary. Safe to call from either side, any number of
    /// times — only the first call acts.
    ///
    /// @param[in] pair Pair state.
    void closePair(ProxyPair& pair)
    {
        if (pair.phase == PairPhase::Closed)
            return;

        try
        {
            flushMitm(pair);
        }
        catch (const std::exception& e)
        {
            CSK_LOG_WARNING("proxy: flush on close failed: %s", e.what());
        }

        pair.phase = PairPhase::Closed;
        closeOther(pair.downstreamKey);
        closeOther(pair.upstreamKey);

        printSummary(pair);
    }

    /// Drain the downstream receive ring right after a decision.
    /// The ClientHello and everything that arrived during probing were
    /// never consumed; push them through the phase handler now — the
    /// client waits for a ServerHello and may not send anything else.
    ///
    /// @param[in] session Downstream pair session.
    /// @param[in] ctx     Downstream session context.
    /// @param[in] pair    Pair state (phase already updated).
    void drainRing(Session* session, ProxyContext& ctx, ProxyPair& pair)
    {
        auto* conn = mgr_->template getContext<TcpConnection>(session);
        if (!conn || !conn->rxRing)
            return;

        RxStreamReader reader {conn->rxRing};

        if (pair.phase == PairPhase::Mitm)
            forwardMitm(session, ctx, pair, reader);
        else
            forwardRaw(session, ctx, pair, reader);
    }

    /// Abort the flow with a RST and close the session.
    ///
    /// @param[in] session Session to abort.
    /// @param[in] ctx     Session context (unused).
    /// @param[in] pair    Pair state (unused).
    void blockFlow(Session* session, ProxyContext& ctx, ProxyPair& pair)
    {
        auto* conn = mgr_->template getContext<TcpConnection>(session);
        if (conn)
        {
            auto out = snet::tcp::TcpStateMachine::onAppAbort(*conn);
            if (out.type == snet::tcp::TcpOutput::Type::SendReset)
            {
                conn->pendingOutput = out;
                conn->hasPendingOutput = true;
                if (tx_)
                    tx_->pump(session);
            }
        }
        (void)ctx;
        (void)pair;
    }

    /// Close the session identified by the given key (gracefully or RST).
    ///
    /// @param[in] key Session key of the peer to close.
    void closeOther(uint32_t key)
    {
        auto* other = mgr_->find(key);
        if (!other)
            return;

        auto* otherConn = mgr_->template getContext<TcpConnection>(other);
        if (!otherConn || otherConn->closed)
            return;

        auto out = snet::tcp::TcpStateMachine::onAppClose(*otherConn);
        if (out.type == snet::tcp::TcpOutput::Type::Send || out.type == snet::tcp::TcpOutput::Type::SendReset)
        {
            otherConn->pendingOutput = out;
            otherConn->hasPendingOutput = true;
            if (tx_)
                tx_->pump(other);
        }
    }

    /// Print a short summary of the pair (endpoints, SNI, decision, bytes).
    ///
    /// @param[in] pair Pair state to summarize.
    void printSummary(const ProxyPair& pair) const
    {
        printf("\n═══ TLS proxy session summary ═══\n");
        printf("  %s:%u <-> %s:%u\n",
               pair.clientIP.toString().c_str(),
               pair.clientPort,
               pair.serverIP.toString().c_str(),
               pair.serverPort);
        printf("  SNI:    %s\n", pair.clientSni.empty() ? "(none)" : pair.clientSni.c_str());
        printf("  Decision: %s\n",
               pair.decision == InspectionDecision::Mitm    ? "MITM"
               : pair.decision == InspectionDecision::Block ? "Block"
                                                            : "Bypass");
        printf("  Bytes:  c->s %lu, s->c %lu\n", pair.bytesToServer, pair.bytesToClient);
        printf("═════════════════════════════════\n\n");
    }

    SessionManagerType* mgr_;   ///< Session manager (not owned).
    TransmitHandler* tx_;       ///< Transmit handler (not owned).
    TlsDecisionEngine* engine_; ///< Decision engine (not owned).
    Acceptor* acceptor_;        ///< Acceptor used to open upstream (not owned).
    pki::CertCache* certCache_; ///< PKI cert cache for MITM forging (not owned, nullable).
    std::string certPolicy_;    ///< Certificate name the PKI manager resigns with.

    crypto::KeyPtr mitmLeafKey_; ///< Single leaf key reused for every forged cert.
};

} // namespace snet::proxy