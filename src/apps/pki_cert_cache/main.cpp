#include <thread>
#include <random>
#include <future>
#include <snet/pki/cert_cache.hpp>

#include <casket/utils/singleton.hpp>
#include <snet/crypto/cert.hpp>
#include <snet/crypto/cert_authority.hpp>
#include <snet/crypto/rsa_asymm_key.hpp>
#include <snet/crypto/asymm_key.hpp>

namespace snet::pki
{

namespace
{
    std::unique_ptr<CertCache> cache;
    std::vector<crypto::X509CertPtr> testOriginCerts;
    std::vector<std::string> testPolicies;
    crypto::KeyPtr testForgedKey;
}

static std::string CertName(int idx)
{
    return "CN=End Certificate for benchmark " + std::to_string(idx);
}

void Setup(int numCerts)
{
    auto rootKey = crypto::RsaAsymmKey::generate(2048);
    crypto::CertAuthority certAuth(std::move(rootKey), "CN=Test CA for benchmark");

    CacheConfig config;
    /// @todo: fix path
    config.socketPath = "/home/voev/snet_pkimgr.sock";
    config.workerThreads = std::min<size_t>(2, std::thread::hardware_concurrency());
    config.l2Ttl = std::chrono::seconds(60);
    config.l1Ttl = std::chrono::seconds(3600);

    cache = std::make_unique<CertCache>(config);
    testForgedKey = crypto::RsaAsymmKey::generate(2048);

    testOriginCerts.reserve(numCerts);
    testPolicies.reserve(numCerts);

    for (int i = 1; i < numCerts; ++i)
    {
        auto originKey = crypto::RsaAsymmKey::generate(2048);
        testOriginCerts.push_back(certAuth.sign(CertName(i), originKey));
        testPolicies.push_back("test_policy_" + std::to_string(i % 11));
    }

    std::cout << "Initialized " << testOriginCerts.size() << " certs\n";
}

void Run(int iterations)
{
    size_t idx = 0;
    auto start = std::chrono::steady_clock::now();

    for (int i = 0; i < iterations; ++i)
    {
        auto cert = cache->get(testOriginCerts[idx % testOriginCerts.size()].get(),
                               testPolicies[idx % testPolicies.size()],
                               testForgedKey);
        if (cert)
        {
            volatile auto p = cert.get();
            (void)p;
        }
        ++idx;
    }

    auto end = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(end - start).count();

    std::cout << "Iterations: " << iterations << "\n";
    std::cout << "Total time: " << elapsed << " us\n";
    std::cout << "Avg per iteration: "
              << (static_cast<double>(elapsed) / iterations) << " us\n";
}

void PrintStats()
{
    if (cache)
    {
        auto s = cache->getStats();
        std::cerr << "l2=" << s.l2Size
                  << " processed=" << s.workerProcessed
                  << " failed=" << s.workerFailed << "\n";
    }
}

void Teardown()
{
    cache.reset();
    CertCache::clearThreadLocalCache();
    testOriginCerts.clear();
    testPolicies.clear();
}

} // namespace snet::pki

int main()
{
    using namespace snet::pki;

    constexpr int kNumCerts = 10;
    constexpr int kIterations = 100000;

    Setup(kNumCerts);
    Run(kIterations);
    PrintStats();
    Teardown();

    return 0;
}