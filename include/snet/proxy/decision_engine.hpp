#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <casket/nonstd/string_view.hpp>
#include <unordered_map>
#include <vector>

#include <snet/crypto/cert.hpp>
#include <snet/probe/i_probe_client.hpp>
#include <snet/proxy/decision_cache.hpp>
#include <snet/proxy/proxy_types.hpp>

#include <casket/log/log.hpp>

namespace snet::proxy
{

/// Decision policy: maps SNI and certificate chain to a verdict.
/// Implemented in main as a lambda, registered once.
/// @param chain Probed certificate chain (owning stack lives in the
///              engine during the call), or null when the probe failed.
using InspectionPolicy = std::function<InspectionDecision(nonstd::string_view sni, const CertStack* chain)>;

/// Decision engine: cache + probe + deduplication.
///
/// Responsibilities:
///   * On a decision request — check the cache first.
///   * On cache-miss — start a probe (if not already running for this SNI).
///   * While a probe is in flight — new requests for the same SNI wait on it.
///   * On completion — apply policy, store in cache, wake all waiters.
///
/// Saves full RTTs: 99% of requests are resolved by cache hit, the rest
/// are deduplicated per SNI.
class TlsDecisionEngine
{
public:
    /// Completion callback: decision plus the probed certificate chain
    /// (owned by the cache; the raw view is only valid during the call).
    /// Null chain when the probe failed.
    using DecisionCallback = std::function<void(InspectionDecision, const CertStack*)>;

    /// @param[in] probe  Probe client connection used to fetch the certificate chain.
    /// @param[in] cache  Decision cache keyed by SNI.
    /// @param[in] policy Verdict policy applied on probe success.
    TlsDecisionEngine(probe::IProbeClient& probe, DecisionCache& cache, InspectionPolicy policy)
        : probe_(probe)
        , cache_(cache)
        , policy_(std::move(policy))
    {
    }

    /// Asynchronous decision request. The callback is invoked exactly once.
    ///
    /// Resolves from cache if possible; otherwise starts or joins an
    /// in-flight probe for the given SNI.
    ///
    /// @param[in] sni        Server Name Indication to resolve; may be empty
    ///                       — then the probe runs without SNI and the name
    ///                       is resolved from the leaf certificate's CN.
    /// @param[in] serverIP   Upstream server address for the probe.
    /// @param[in] serverPort Upstream server port for the probe.
    /// @param[in] cb         Completion callback receiving the decision and,
    ///                       when available, the probed certificate chain.
    void request(std::string sni, const snet::layers::IPAddress& serverIP, uint16_t serverPort, uint32_t downstreamKey,
                 DecisionCallback cb)
    {
        // 1. Cache. Empty SNI is keyed by server address: no-SNI clients
        // hitting different servers must not share a verdict.
        const std::string key = sni.empty() ? noSniKey(serverIP, serverPort) : sni;

        if (auto cached = cache_.lookup(key))
        {
            cb(cached->decision, cached->chain);
            return;
        }

        // 2. Deduplication.
        std::shared_ptr<InFlight> inflight;
        {
            std::lock_guard lock(mtx_);
            auto it = inFlight_.find(key);
            if (it != inFlight_.end())
            {
                inflight = it->second;
                inflight->waiters.push_back(std::move(cb));
                return;
            }

            inflight = std::make_shared<InFlight>();
            inflight->key = key;
            inflight->sni = sni;
            inflight->waiters.push_back(std::move(cb));
            inFlight_[key] = inflight;
        }

        // 3. Start probe.
        probe_.asyncProbe(sni,
                          serverIP,
                          serverPort,
                          downstreamKey,
                          [this, inflight](probe::ProbeResult r)
                          {
                              onProbeComplete(inflight, std::move(r));
                          });
    }

    /// @return Number of SNIs with a probe currently in flight.
    size_t pendingCount() const
    {
        std::lock_guard lock(mtx_);
        return inFlight_.size();
    }

private:
    /// State for a single in-flight probe keyed by cache key.
    struct InFlight
    {
        std::string key;                                       ///< Cache/dedup key (address-based when no SNI).
        std::string sni;                                       ///< Requested SNI (empty for no-SNI probes).
        std::vector<DecisionCallback> waiters;                 ///< Callbacks awaiting the verdict.
    };

    /// Cache key for a connection without SNI: the server address is the
    /// only identity available. The space makes it uncollidable with a
    /// real hostname.
    static std::string noSniKey(const snet::layers::IPAddress& serverIP, uint16_t serverPort)
    {
        return "no-sni " + serverIP.toString() + " " + std::to_string(serverPort);
    }

    /// Finalize a probe: apply policy, store the decision in cache,
    /// remove the in-flight entry, and notify all waiters.
    ///
    /// A probe started without SNI resolves the name from the leaf
    /// certificate's commonName; the cache is then enriched under both
    /// the resolved name (so later SNI requests hit it) and the original
    /// (empty) request key (so later no-SNI requests hit it).
    ///
    /// @param[in] inflight In-flight entry the probe belongs to.
    /// @param[in] result   Probe result (chain on success, error otherwise).
    void onProbeComplete(const std::shared_ptr<InFlight>& inflight, probe::ProbeResult result)
    {
        InspectionDecision decision = InspectionDecision::Bypass;
        crypto::CertStack1Ptr chain;
        std::string name = inflight->sni;

        if (result.status == probe::ProbeResult::Status::Ok)
        {
            if (name.empty() && result.chain && sk_X509_num(result.chain.get()) > 0)
                name = crypto::Cert::commonName(sk_X509_value(result.chain.get(), 0));

            decision = policy_ ? policy_(name, result.chain.get()) : InspectionDecision::Bypass;

            if (result.chain && sk_X509_num(result.chain.get()) > 0)
                chain = std::move(result.chain);
        }
        else
        {
            CSK_LOG_WARNING("probe for %s failed, defaulting to Bypass", inflight->key.c_str());
        }

        // The cache takes ownership; waiters below get a raw view that
        // stays valid because the cache keeps the entry alive.
        const CertStack* chainView = chain.get();

        // Store under the resolved name (CN for no-SNI probes — enriches
        // later requests carrying that SNI) and, when it differs, under the
        // original request key (so identical requests hit the cache).
        const std::string& primary = name.empty() ? inflight->key : name;
        crypto::CertStack1Ptr dup = (primary != inflight->key) ? crypto::Cert::cloneStack(chainView) : nullptr;

        cache_.store(primary, decision, std::move(chain));
        if (dup)
            cache_.store(inflight->key, decision, std::move(dup));

        // Extract waiters under the lock and remove the in-flight entry.
        std::vector<DecisionCallback> waiters;
        {
            std::lock_guard lock(mtx_);
            auto it = inFlight_.find(inflight->key);
            if (it != inFlight_.end())
            {
                waiters = std::move(it->second->waiters);
                inFlight_.erase(it);
            }
        }

        for (auto& cb : waiters)
            cb(decision, chainView);
    }

    probe::IProbeClient& probe_; ///< Probe connection (not owned).
    DecisionCache& cache_;    ///< Decision cache (not owned).
    InspectionPolicy policy_; ///< Verdict policy.

    mutable std::mutex mtx_;                                              ///< Guards inFlight_.
    std::unordered_map<std::string, std::shared_ptr<InFlight>> inFlight_; ///< Active probes keyed by cache key.
};

} // namespace snet::proxy