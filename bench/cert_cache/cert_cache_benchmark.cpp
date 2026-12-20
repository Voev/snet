#include <benchmark/benchmark.h>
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

static std::string CertName(int idx)
{
    return "CN=End Certificate for benchmark " + std::to_string(idx);
}

class CertCacheBenchmark : public benchmark::Fixture
{
protected:
    void SetUp(const benchmark::State& st) override
    {
        auto rootKey = crypto::RsaAsymmKey::generate(2048);
        crypto::CertAuthority certAuth(std::move(rootKey), "CN=Test CA for benchmark");

        CacheConfig config;
        config.socketPath = "/home/voev/snet_pkimgr.sock";
        config.workerThreads = std::min<size_t>(2, std::thread::hardware_concurrency());
        config.l2Ttl = std::chrono::seconds(60);
        config.l1Ttl = std::chrono::seconds(3600);

        cache = std::make_unique<CertCache>(config);
        testForgedKey = crypto::RsaAsymmKey::generate(2048);

        for (int i = 0; i < st.range(0); ++i)
        {
            auto originKey = crypto::RsaAsymmKey::generate(2048);

            testOriginCerts.push_back(certAuth.sign(CertName(i), rootKey));
            testPolicies.push_back("policy_" + std::to_string(i % 10));
        }
    }

    void TearDown(const benchmark::State&) override
    {
        cache.reset();
        testOriginCerts.clear();
        testPolicies.clear();
    }

    std::unique_ptr<CertCache> cache;
    std::vector<crypto::X509CertPtr> testOriginCerts;
    std::vector<std::string> testPolicies;
    crypto::KeyPtr testForgedKey;
};

BENCHMARK_DEFINE_F(CertCacheBenchmark, SequentialGet)(benchmark::State& state)
{
    size_t idx = 0;
    for (auto _ : state)
    {
        auto cert = cache->get(testOriginCerts[idx % testOriginCerts.size()].get(),
                               testPolicies[idx % testPolicies.size()],
                               testForgedKey);
        benchmark::DoNotOptimize(cert);
        ++idx;
    }
}

BENCHMARK_REGISTER_F(CertCacheBenchmark, SequentialGet)
    ->Args({100})
    ->Args({1000})
    ->Args({10000})
    ->Unit(benchmark::kMicrosecond);

} // namespace snet::pki

BENCHMARK_MAIN();