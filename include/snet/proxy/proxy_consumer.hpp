#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>

#include <snet/session/session_manager.hpp>
#include <snet/tcp/tcp_stream.hpp>
#include <snet/tcp/tcp_transmit_handler.hpp>

#include <snet/proxy/proxy_context.hpp>
#include <snet/proxy/decision_engine.hpp>
#include <snet/proxy/proxy_acceptor.hpp>

#include <snet/probe/tcp_byte_writer.hpp>

#include <snet/utils/print_hex.hpp>

#include <casket/log/log.hpp>

namespace snet::proxy
{

/// Split-proxy consumer.
///
/// Pair lifecycle:
///   1. Waiting — client TCP established, ClientHello not yet received.
///   2. ClientHello arrives → buffered in pair.bufferedClientHello,
///      SNI extracted, decision engine started.
///   3. While Probing — downstream does not relay any bytes.
///   4. Decision Bypass:
///        - open upstream;
///        - relay the ORIGINAL ClientHello to upstream as-is;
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
    using TransmitHandler = snet::tcp::TcpTransmitHandler<SessionManagerType>; ///< Transmit handler type.
    using Acceptor = ProxyAcceptor<SessionManagerType>;                        ///< Upstream opener.
    using TlsSession = snet::tls::Session;                                     ///< TLS session type used for MITM.

    /// @param[in] mgr      Session manager owning contexts and sessions.
    /// @param[in] tx       Transmit handler used to pump outgoing packets.
    /// @param[in] engine   Decision engine resolving SNI to a verdict.
    /// @param[in] acceptor Acceptor used to open the upstream connection.
    ProxyConsumer(SessionManagerType* mgr, TransmitHandler* tx, TlsDecisionEngine* engine, Acceptor* acceptor)
        : mgr_(mgr)
        , tx_(tx)
        , engine_(engine)
        , acceptor_(acceptor)
    {
    }

    /// Handle stream data arriving on a pair session.
    ///
    /// Dispatches on the pair phase: buffers ClientHello in Waiting,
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
        CSK_LOG_WARNING("onStreamData: pair=%p", static_cast<void*>(ctx ? ctx->pair.get() : nullptr));

        auto& pair = *ctx->pair;

        switch (pair.phase)
        {
        case PairPhase::Waiting:
            handleWaiting(session, *ctx, pair, reader);
            break;

        case PairPhase::Probing:
        {
            // Keep buffering while probe is in flight: client may retransmit
            // ClientHello or start sending early data. All of it must be
            // flushed to upstream by pushToUpstream() after the decision.
            while (reader.available() > 0)
            {
                auto stream = reader.peek();
                if (stream.empty())
                    break;
                ctx->bufferedClientHello.insert(
                    ctx->bufferedClientHello.end(), stream.data(), stream.data() + stream.size());
                reader.consume(stream.size());
            }
            break;
        }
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
    /// Waiting phase: buffer ClientHello, determine SNI, start probe.
    /// Buffer incoming bytes, extract the SNI once available, and start
    /// the decision request, transitioning the pair to Probing.
    ///
    /// @param[in] session Pair session.
    /// @param[in] ctx     Session context.
    /// @param[in] pair    Pair state.
    /// @param[in] reader  Reader over available bytes.
    void handleWaiting(Session* session, ProxyContext& ctx, ProxyPair& pair, snet::tcp::IStreamReader& reader)
    {
        if (!ctx.isDownstream)
            return;

        if (!pair.serverTls)
        {
            pair.serverTls = std::make_unique<TlsSession>(pair.pool);
            pair.serverTls->setMonitor(false);
        }

        while (reader.available() > 0)
        {
            auto span = reader.peek();
            if (span.empty())
                break;

            size_t consumed = 0;
            try
            {
                consumed = pair.serverTls->readRecords(span);
            }
            catch (const std::exception& e)
            {
                CSK_LOG_ERROR("Waiting: readRecords failed: %s", e.what());
                pair.phase = PairPhase::Closed;
                return;
            }

            if (consumed == 0)
                break;

            ctx.bufferedClientHello.insert(ctx.bufferedClientHello.end(), span.data(), span.data() + consumed);
            reader.consume(consumed);
        }

        if (!pair.clientSni.empty())
            return;

        try
        {
            pair.serverTls->processPendingRecords(0,
                                                  [](int8_t, tls::Record*)
                                                  {
                                                  });
        }
        catch (const std::exception& e)
        {
            CSK_LOG_ERROR("Waiting: processPendingRecords failed: %s", e.what());
            pair.phase = PairPhase::Closed;
            return;
        }

        auto& ext = pair.serverTls->getClientExtensions();
        if (auto* sni = ext.get<tls::ServerNameIndicator>())
            pair.clientSni = sni->getHostname();

        if (pair.clientSni.empty())
            return; // ClientHello not complete yet

        CSK_LOG_DEBUG("Proxy: SNI=%s", pair.clientSni.c_str());

        pair.phase = PairPhase::Probing;
        engine_->request(pair.clientSni,
                         pair.serverIP,
                         pair.serverPort,
                         pair.downstreamKey,
                         [this, session](InspectionDecision d)
                         {
                             onDecision(session, d);
                         });
    }

    /// Decision received. Apply it.
    /// Apply a decision: Bypass → splice + flush buffered ClientHello;
    /// Mitm → open upstream + start MITM; Block → RST and close.
    ///
    /// @param[in] session Pair session.
    /// @param[in] d       Decision to apply.
    void onDecision(Session* session, InspectionDecision d)
    {
        auto* ctx = mgr_->template getContext<ProxyContext>(session);
        if (!ctx || !ctx->pair)
            return;
        auto& pair = *ctx->pair;

        pair.decision = d;

        switch (d)
        {
        case InspectionDecision::Bypass:
        {
            acceptor_->openUpstream(session);
            pair.phase = PairPhase::Splice;
            if (!ctx->bufferedClientHello.empty())
            {
                pushToUpstream(session, *ctx, pair, ctx->bufferedClientHello);
                ctx->bufferedClientHello.clear();
            }
            break;
        }
        case InspectionDecision::Mitm:
            acceptor_->openUpstream(session);
            pair.phase = PairPhase::Mitm;
            startMitm(session, *ctx, pair);
            break;

        case InspectionDecision::Block:
            pair.phase = PairPhase::Closed;
            blockFlow(session, *ctx, pair);
            break;
        }
    }

    void startMitm(Session* session, ProxyContext& ctx, ProxyPair& pair)
    {
        if (!pair.clientTls)
        {
            CSK_LOG_ERROR("Mitm: clientTls missing (handleWaiting did not run?)");
            pair.phase = PairPhase::Closed;
            return;
        }

        pair.serverTls = std::make_unique<TlsSession>(pair.pool);
        pair.serverTls->setMonitor(false);

        /*if (mitmKey_ && mitmCert_)
        {
            pair.clientTls->setServerKey(AsymmKey::shallowCopy(mitmKey_));
            pair.clientTls->setCertificate(1, Cert::shallowCopy(mitmCert_));
        }*/

        try
        {
            tls::ClientHello clientHello;
            std::array<tls::ProtocolVersion, 5> versionsBuf;
            auto policy = tls::ClientHelloPolicy::make(clientHello, *pair.serverTls, versionsBuf);
            pair.serverTls->constructClientHello(policy);
        }
        catch (const std::exception& e)
        {
            CSK_LOG_ERROR("Mitm: constructClientHello failed: %s", e.what());
            pair.phase = PairPhase::Closed;
            return;
        }

        pumpTlsOutgoing(session, ctx, pair, /*toClient=*/false, pair.serverTls.get());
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

            utils::printHex(std::cout, stream, "TCP stream");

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

    /// MITM: decrypt, process, re-encrypt.
    /// Skeleton — the full logic is more involved; only structure here.
    /// Feed the reader into the appropriate TLS session, process records,
    /// and emit outgoing bytes to the peer. Currently a placeholder that
    /// drains the reader.
    ///
    /// @param[in] session Pair session (unused).
    /// @param[in] ctx     Session context (unused).
    /// @param[in] pair    Pair state (unused).
    /// @param[in] reader  Reader over available bytes.
    void forwardMitm(Session* session, ProxyContext& ctx, ProxyPair& pair, snet::tcp::IStreamReader& reader)
    {
        auto& inTls = ctx.isDownstream ? pair.clientTls : pair.serverTls;
        const int8_t inSide = ctx.isDownstream ? 0 : 1;

        if (!inTls)
            return;

        while (reader.available() > 0)
        {
            auto span = reader.peek();
            if (span.empty())
                break;

            size_t consumed = 0;
            try
            {
                consumed = inTls->readRecords(span);
            }
            catch (const std::exception& e)
            { /* phase=Closed; return; */
            }
            if (consumed == 0)
                break;
            reader.consume(consumed);

            try
            {
                inTls->processPendingRecords(inSide,
                                             [&](int8_t sideIndex, tls::Record* rec)
                                             {
                                                 handleHandshakeRecord(
                                                     sideIndex, rec, pair, inTls.get() == pair.clientTls.get());
                                             });
            }
            catch (const std::exception& e)
            { /* phase=Closed; return; */
            }
        }

        pumpTlsOutgoing(session, ctx, pair, /*toClient=*/true, pair.clientTls.get());
        pumpTlsOutgoing(session, ctx, pair, /*toClient=*/false, pair.serverTls.get());
    }

    void pumpTlsOutgoing(Session* /*session*/, ProxyContext& ctx, ProxyPair& pair, bool toClient, tls::Session* tls)
    {
        (void)ctx;

        if (!tls)
            return;

        const uint32_t dstKey = toClient ? pair.downstreamKey : pair.upstreamKey;
        auto* dstSession = mgr_->find(dstKey);s
        if (!dstSession)
            return;
        auto* dstConn = mgr_->template getContext<TcpConnection>(dstSession);
        if (!dstConn || dstConn->closed || !dstConn->txRing)
            return;

        probe::TcpByteWriter<SessionManagerType> writer(*tx_, dstSession);
        tls->flush(writer);

        /*if (toClient)
            pair.bytesToClient += tls->getLastWritten();
        else
            pair.bytesToServer += tls->getLastWritten();*/
    }

    void handleHandshakeRecord(int8_t sideIndex, tls::Record* rec, ProxyPair& pair, bool fromClient)
    {
        using namespace snet::tls;
        if (rec->getType() != RecordType::Handshake)
        {
            if (rec->getType() == RecordType::ChangeCipherSpec)
            {
                auto& outSession = fromClient ? pair.serverTls : pair.clientTls;
                auto modified = pair.pool.acquire();
                modified->serializeChangeCipherSpec(outSession->getRecordVersion());
                outSession->addOutgoingRecord(sideIndex, modified);
            }
            return;
        }

        if (fromClient)
        {
            switch (rec->getHandshakeType())
            {
            case HandshakeType::ClientHelloCode:
            {
                auto ch = rec->getHandshake<ClientHello>();
                std::array<ProtocolVersion, 5> versionsBuf;
                auto policy = ClientHelloPolicy::make(ch, *pair.serverTls, versionsBuf);
                pair.serverTls->constructClientHello(policy);
                break;
            }
            case HandshakeType::ClientKeyExchangeCode:
                pair.serverTls->constructClientKeyExchange(sideIndex);
                break;
            case HandshakeType::FinishedCode:
                pair.serverTls->constructFinished(sideIndex);
                break;
            default:
                break;
            }
        }
        else
        {
            switch (rec->getHandshakeType())
            {
            case HandshakeType::ServerHelloCode:
            {
                auto sh = rec->getHandshake<ServerHello>();
                auto policy = ServerHelloPolicy::make(sh, *pair.serverTls);
                pair.clientTls->constructServerHello(policy);
                break;
            }
            case HandshakeType::EncryptedExtensionsCode:
            {
                auto ee = rec->getHandshake<EncryptedExtensions>();
                pair.clientTls->processEncryptedExtensions(ee);
                auto modified = pair.pool.acquire();
                modified->serializeHandshake(HandshakeMessage(std::move(ee)), sideIndex, *pair.clientTls);
                pair.clientTls->addOutgoingRecord(sideIndex, modified);
                break;
            }
            case HandshakeType::CertificateCode:
                pair.clientTls->constructCertificate(sideIndex);
                break;
            case HandshakeType::CertificateVerifyCode:
                pair.clientTls->constructCertificateVerify(sideIndex);
                break;
            case HandshakeType::ServerKeyExchangeCode:
                pair.clientTls->constructServerKeyExchange(sideIndex);
                break;
            case HandshakeType::ServerHelloDoneCode:
                pair.clientTls->constructServerHelloDone(sideIndex);
                break;
            case HandshakeType::FinishedCode:
                pair.clientTls->constructFinished(sideIndex);
                break;
            default:
                break;
            }
        }
    }

    /// Relay an arbitrary buffer into the upstream txRing.
    /// Used on bypass to send the original ClientHello.
    /// Write the given buffer into the upstream txRing (used to flush
    /// the original ClientHello after a Bypass decision).
    ///
    /// @param[in] session Pair session (unused).
    /// @param[in] ctx     Session context (unused).
    /// @param[in] pair    Pair state (byte counters updated).
    /// @param[in] bytes   Bytes to relay.
    void pushToUpstream(Session* session, ProxyContext& ctx, ProxyPair& pair, const std::vector<uint8_t>& bytes)
    {
        (void)session;
        (void)ctx;

        if (bytes.empty())
            return;

        const uint32_t dstKey = ctx.isDownstream ? pair.upstreamKey : pair.downstreamKey;
        auto* dstSession = mgr_->find(dstKey);
        if (!dstSession)
            return;

        auto* dstConn = mgr_->template getContext<TcpConnection>(dstSession);
        if (!dstConn || !dstConn->txRing)
            return;

        // Write whatever fits. The remainder will be sent later — but
        // since ClientHello is usually < MSS, no overflow is expected.
        size_t off = 0;
        while (off < bytes.size())
        {
            const size_t free = dstConn->txRing->freeSpace();
            if (free == 0)
                break;

            const size_t chunk = std::min(free, bytes.size() - off);
            const size_t w = dstConn->txRing->write(bytes.data() + off, chunk);
            off += w;
            pair.bytesToServer += w;
            if (w < chunk)
                break;
        }

        if (tx_)
            tx_->pump(dstSession);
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

    // Extract SNI from the buffered ClientHello.
    // Wrapper: locates the TLS record carrying a handshake ClientHello,
    // then calls extractSni over the extensions.
    /// Extract the SNI from a buffered ClientHello.
    ///
    /// @param[in] buf Buffered ClientHello bytes.
    /// @return SNI string, or empty if not present / not yet complete.
    static std::string extractSniFromClientHello(const std::vector<uint8_t>& buf);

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
};

} // namespace snet::proxy