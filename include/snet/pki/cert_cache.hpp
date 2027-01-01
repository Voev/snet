#pragma once
#include <chrono>
#include <memory>
#include <thread>
#include <vector>
#include <atomic>
#include <functional>
#include <iostream>
#include <cassert>

#include <casket/json/json.hpp>
#include <casket/types/ttl_cache.hpp>
#include <casket/lock_free/queue.hpp>
#include <casket/client/generic_client.hpp>

/// @todo move to casket
#include <snet/pki/ttl_cache.hpp>
#include <snet/pki/cert_fingerprint.hpp>
#include <snet/pki/types.hpp>

#include <snet/crypto/cert.hpp>
#include <snet/crypto/asymm_key.hpp>
#include <snet/crypto/cert_authority.hpp>

namespace snet::pki
{

using L1CertCache = casket::TtlCache<CertFingerprint, crypto::X509CertPtr>;

using L2CertCache = casket::concurrency::TtlCache<CertFingerprint, crypto::X509CertPtr>;

struct CacheConfig
{
    std::chrono::seconds l1Ttl{3600}; // L1 cache TTL
    std::chrono::seconds l2Ttl{300};  // L2 cache TTL
    std::chrono::seconds staleTtl{86400};
    size_t workerThreads{4};
    size_t batchSize{8};
    std::chrono::milliseconds queueTimeout{100};
    std::chrono::milliseconds popTimeout{10};
    std::string socketPath;
    std::chrono::milliseconds timeout{1000};
};

class WorkerPool
{
public:
    using Clock = std::chrono::steady_clock;
    using EnricherFunc = std::function<crypto::X509CertPtr(
        size_t workerId, const std::string& policy, const std::string& originCert, const std::string& forgedKey)>;

    struct EnrichmentTask
    {
        CertFingerprint fingerprint;
        std::string policy;
        std::string originCert;
        std::string forgedKey;
        Clock::time_point enqueueTime;
        uint64_t attempt = 0;

        EnrichmentTask() = default;
        EnrichmentTask(CertFingerprint fp, std::string p, std::string c, std::string k)
            : fingerprint(fp)
            , policy(std::move(p))
            , originCert(std::move(c))
            , forgedKey(std::move(k))
            , enqueueTime(Clock::now())
        {
        }
    };

    WorkerPool(EnricherFunc enricher, L2CertCache* l2, const CacheConfig& cfg = CacheConfig{})
        : enricher(std::move(enricher))
        , l2Cache(l2)
        , config(cfg)
    {
        for (size_t i = 0; i < config.workerThreads; ++i)
        {
            workers.emplace_back(
                [this, i]
                {
                    workerLoop(i);
                });
        }
    }

    ~WorkerPool()
    {
        stop();
    }

    void stop()
    {
        bool expected = true;
        if (!running.compare_exchange_strong(expected, false))
            return;
        for (auto& w : workers)
            if (w.joinable())
                w.join();
        workers.clear();
    }

    void enrichAsync(const CertFingerprint fp, const std::string& policy, const std::string& originCert,
                     const std::string& forgedKey)
    {
        if (!running)
            return;

        EnrichmentTask task(fp, policy, originCert, forgedKey);
        requestQueue.push(task);
    }

    uint64_t getProcessedCount() const
    {
        return totalProcessed.load();
    }
    uint64_t getFailedCount() const
    {
        return totalFailed.load();
    }

private:
    void workerLoop(size_t workerId)
    {
        std::vector<EnrichmentTask> batch;
        batch.reserve(config.batchSize);

        while (running)
        {
            batch.clear();

            auto first = requestQueue.pop();
            if (!first.has_value())
            {
                std::this_thread::sleep_for(config.popTimeout);
                continue;
            }
            batch.push_back(std::move(first.value()));

            auto deadline = Clock::now() + config.queueTimeout;
            while (batch.size() < config.batchSize && Clock::now() < deadline)
            {
                auto next = requestQueue.pop();
                if (!next.has_value())
                    break;
                batch.push_back(std::move(next.value()));
            }

            processBatch(batch, workerId);
        }
    }

    void processBatch(std::vector<EnrichmentTask>& batch, size_t workerId)
    {
        for (auto& task : batch)
        {
            auto start = Clock::now();

            try
            {
                auto now = Clock::now();
                auto existing = l2Cache->get(task.fingerprint, now);
                if (existing)
                {
                    continue;
                }

                if (auto enrichedValue = enricher(workerId, task.policy, task.originCert, task.forgedKey))
                {
                    auto expiry = now + config.l2Ttl;

                    l2Cache->put(task.fingerprint, std::move(enrichedValue), expiry);
                    totalProcessed++;
                }
                else
                {
                    totalFailed++;
                    std::cerr << "Enricher returned null for key: " << task.fingerprint.hash << std::endl;
                }
            }
            catch (const std::exception& e)
            {
                totalFailed++;
                std::cerr << "Enrichment failed for key: " << task.fingerprint.hash << " " << task.attempt
                          << ", error: " << e.what() << std::endl;

                // Retry logic with exponential backoff
                if (task.attempt < 3)
                {
                    task.attempt++;
                    task.enqueueTime = Clock::now();
                    requestQueue.push(task);

                    std::this_thread::sleep_for(std::chrono::milliseconds(100 * (1 << task.attempt)));
                }
            }

            auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start);

            if (duration > std::chrono::seconds(5))
            {
                std::cerr << "Slow enrichment for key: " << task.fingerprint.toString() << ", took " << duration.count()
                          << "ms" << std::endl;
            }
        }
    }

private:
    casket::lock_free::Queue<EnrichmentTask> requestQueue;
    std::vector<std::thread> workers;
    std::atomic<bool> running{true};

    EnricherFunc enricher;
    L2CertCache* l2Cache;
    CacheConfig config;

    std::atomic<uint64_t> totalProcessed{0};
    std::atomic<uint64_t> totalFailed{0};
};

class CertCache
{
private:
    using Clock = std::chrono::steady_clock;
    using Client = casket::GenericClient<casket::UnixSocket>;

    struct ClientSlot
    {
        std::unique_ptr<Client> client;
        bool connected = false;
    };

    CacheConfig config_;
    L2CertCache l2Cache;
    std::vector<ClientSlot> clients_;
    WorkerPool workerPool;
    /// @todo TEMPORARY: in-process CA, see setLocalCA().
    std::shared_ptr<crypto::CertAuthority> localCA_;

    static inline thread_local std::unique_ptr<L1CertCache> tl_L1Cache;
    static inline thread_local Clock::time_point tl_L2Refresh;
    static inline thread_local bool tl_L1Initialized = false;

    void ensureL1Cache()
    {
        if (!tl_L1Initialized)
        {
            tl_L1Cache = std::make_unique<L1CertCache>(1024);
            tl_L1Initialized = true;
            tl_L2Refresh = Clock::now();
        }
    }

public:
    CertCache(const CacheConfig& cfg = CacheConfig{})
        : config_(cfg)
        , l2Cache(256, cfg.l2Ttl)
        , clients_(createClients(cfg))
        , workerPool(
              [this](size_t id, const std::string& policy, const std::string& originCert, const std::string& forgedKey)
              {
                  return enrichCertificate(id, policy, originCert, forgedKey);
              },
              &l2Cache, cfg)
    {
    }

    ~CertCache()
    {
        workerPool.stop();
    }

    crypto::X509CertPtr get(X509Cert* originCert, const std::string& policy, Key* forgedKey)
    {
        if (!originCert)
            return nullptr;

        ensureL1Cache();

        auto key = CertFingerprintGenerator::generate(originCert, EVP_sha1());
        auto now = Clock::now();

        if (auto value = tl_L1Cache->get(key, now))
        {
            return crypto::Cert::shallowCopy(*value);
        }

        if (auto val = l2Cache.get(key, now))
        {
            promoteToL1(key, crypto::Cert::shallowCopy(*val), now);
            return crypto::Cert::shallowCopy(*val);
        }

        auto base64OriginCert = crypto::Cert::toBase64(originCert);
        auto base64PurgedKey = crypto::AsymmKey::toBase64(KeyType::Public, forgedKey);
        workerPool.enrichAsync(key, policy, base64OriginCert, base64PurgedKey);

        return nullptr;
    }

    crypto::X509CertPtr peek(X509Cert* originCert)
    {
        if (!originCert)
            return nullptr;

        ensureL1Cache();

        auto key = CertFingerprintGenerator::generate(originCert, EVP_sha1());
        auto now = Clock::now();

        if (auto value = tl_L1Cache->get(key, now))
        {
            return crypto::Cert::shallowCopy(*value);
        }

        if (auto val = l2Cache.get(key, now))
        {
            promoteToL1(key, crypto::Cert::shallowCopy(*val), now);
            return crypto::Cert::shallowCopy(*val);
        }

        return nullptr;
    }

    crypto::X509CertPtr getBlocking(X509Cert* originCert, const std::string& policy, Key* forgedKey,
                                    std::chrono::milliseconds timeout)
    {
        auto start = Clock::now();

        // Kick enrichment once, then poll the cache only.
        if (auto val = get(originCert, policy, forgedKey))
        {
            return val;
        }

        while (Clock::now() - start <= timeout)
        {
            if (auto val = peek(originCert))
            {
                return val;
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }

        std::cerr << "Timeout waiting for certificate enrichment" << std::endl;
        return nullptr;
    }

    struct CacheStats
    {
        size_t l2Size;
        uint64_t workerProcessed;
        uint64_t workerFailed;
    };

    CacheStats getStats() const
    {
        return {.l2Size = l2Cache.size(),
                .workerProcessed = workerPool.getProcessedCount(),
                .workerFailed = workerPool.getFailedCount()};
    }

    static void clearThreadLocalCache()
    {
        if (tl_L1Initialized)
        {
            tl_L1Cache.reset();
            tl_L1Initialized = false;
        }
    }

    void refreshL1FromL2()
    {
        ensureL1Cache();
    }

    /// @brief Installs an in-process CA used to re-sign forged certificates.
    /// @todo TEMPORARY until the snet_pki_manager daemon is deployed; drop
    ///       together with the stub in enrichCertificate().
    void setLocalCA(std::shared_ptr<crypto::CertAuthority> ca)
    {
        localCA_ = std::move(ca);
    }

private:
    static std::vector<ClientSlot> createClients(const CacheConfig& cfg)
    {
        size_t n = std::max<size_t>(1, cfg.workerThreads);
        std::vector<ClientSlot> v;
        v.reserve(n);
        for (size_t i = 0; i < n; ++i)
            v.push_back(ClientSlot{std::make_unique<Client>(), false});
        return v;
    }

    crypto::X509CertPtr enrichCertificate(size_t workerId, const std::string& policy, const std::string& originCert,
                                          const std::string& publicKey)
    {
        /// @todo TEMPORARY stub: re-sign in-process with a locally loaded CA.
        ///       Out-of-process signing via the snet_pki_manager daemon over
        ///       its unix socket is disabled for now (commented out below);
        ///       restore it once daemon deployment is sorted out.
        (void)workerId;
        (void)policy;

        if (!localCA_)
        {
            std::cerr << "no local CA configured for in-process re-signing" << std::endl;
            return nullptr;
        }

        auto origin = crypto::Cert::fromBase64(originCert);
        if (!origin)
        {
            std::cerr << "failed to decode origin certificate" << std::endl;
            return nullptr;
        }

        auto subjectKey = crypto::AsymmKey::fromBase64(KeyType::Public, publicKey);
        if (!subjectKey)
        {
            std::cerr << "failed to decode subject public key" << std::endl;
            return nullptr;
        }

        return localCA_->resign(subjectKey.get(), origin.get());

        /* @todo pki-manager: external re-signing over unix socket, disabled, see above.
        auto& slot = clients_[workerId];

        if (!slot.connected)
        {
            std::error_code ec;
            if (!slot.client->connect(config_.socketPath, -1, false, ec))
            {
                std::cerr << "connect failed: " << ec.message() << std::endl;
                return nullptr;
            }
            if (!slot.client->isConnected(config_.timeout, ec))
            {
                std::cerr << "connect timeout: " << ec.message() << std::endl;
                slot.client->close();
                return nullptr;
            }
            slot.connected = true;
        }

        auto params = casket::json::Object();
        params.insert("name", policy);
        params.insert("subj_pubkey", publicKey);
        params.insert("origin_cert", originCert);

        snet::pki::PKIManagerCommand request;
        request.command = "resign-cert";
        request.args = casket::json::toJson(params);

        std::error_code ec;
        if (!slot.client->send(request, ec))
        {
            std::cerr << "send failed: " << ec.message() << std::endl;
            slot.client->close();
            slot.connected = false;
            return nullptr;
        }

        auto response = slot.client->receive<snet::pki::PKIManagerResponse>(ec);
        if (!response)
        {
            std::cerr << "receive failed: ec=" << ec.value() << " (" << ec.message() << ")" << std::endl;
            slot.client->close();
            slot.connected = false;
            return nullptr;
        }

        if (response->retcode != "0")
        {
            std::cerr << "server error: retcode=" << response->retcode
                      << " body=" << (response->body.has_value() ? *response->body : "<none>") << std::endl;
            return nullptr;
        }

        if (!response->body.has_value() || response->body->empty())
        {
            std::cerr << "empty body, retcode=" << response->retcode << std::endl;
            return nullptr;
        }

        return crypto::Cert::fromBase64(response->body.value());
        */
    }

    void promoteToL1(const CertFingerprint& fingerprint, crypto::X509CertPtr value, Clock::time_point now)
    {
        auto expiry = now + config_.l1Ttl;
        tl_L1Cache->put(fingerprint, std::move(value), expiry);
    }
};

} // namespace snet::pki