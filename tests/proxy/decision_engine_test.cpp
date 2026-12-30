#include <gtest/gtest.h>

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <openssl/x509.h>

#include <snet/crypto/cert.hpp>
#include <snet/crypto/cert_authority.hpp>
#include <snet/crypto/rsa_asymm_key.hpp>
#include <snet/layers/l3/ip_address.hpp>
#include <snet/proxy/decision_engine.hpp>

using namespace snet;
using namespace snet::crypto;
using namespace snet::proxy;
using namespace snet::probe;

namespace
{

class MockProbeClient final : public IProbeClient
{
public:
    struct Call
    {
        std::string sni;
        std::string ip;
        uint16_t port{0};
        uint32_t downstreamKey{0};
    };

    void asyncProbe(std::string sni,
                    const layers::IPAddress& serverIP,
                    uint16_t serverPort,
                    uint32_t downstreamKey,
                    Callback cb) override
    {
        calls.push_back(Call{std::move(sni), serverIP.toString(), serverPort, downstreamKey});
        pending.push_back(std::move(cb));
    }

    /// Completes the oldest started probe with the given result.
    void completeOldest(ProbeResult result)
    {
        ASSERT_FALSE(pending.empty());
        auto cb = std::move(pending.front());
        pending.erase(pending.begin());
        cb(std::move(result));
    }

    std::vector<Call> calls;
    std::vector<Callback> pending;
};

layers::IPAddress ip4(const char* str)
{
    return layers::IPAddress{layers::IPv4Address{str}};
}

} // namespace

class TlsDecisionEngineTest : public testing::Test
{
public:
    TlsDecisionEngineTest()
        : ca_(RsaAsymmKey::generate(2048), "CN=Test Root CA")
    {
    }

protected:
    /// A one-element chain whose leaf carries the given CN.
    crypto::CertStack1Ptr makeChain(const char* commonName)
    {
        KeyPtr key;
        X509CertPtr cert;
        EXPECT_NO_THROW(key = RsaAsymmKey::generate(2048));
        EXPECT_NO_THROW(cert = ca_.sign(commonName, key));

        crypto::CertStack1Ptr stack(sk_X509_new_null());
        EXPECT_NE(stack, nullptr);
        X509_up_ref(cert.get()); // the stack takes ownership of this reference
        EXPECT_GT(sk_X509_push(stack.get(), cert.get()), 0);

        return stack;
    }

    CertAuthority ca_;
};

TEST_F(TlsDecisionEngineTest, CacheHitResolvesSynchronouslyWithoutProbe)
{
    MockProbeClient probe;
    DecisionCache cache;
    cache.store("cached.example", InspectionDecision::Block);

    TlsDecisionEngine engine(probe, cache, [](nonstd::string_view, const CertStack*) { return InspectionDecision::Mitm; });

    InspectionDecision decision = InspectionDecision::Bypass;
    bool called = false;
    engine.request("cached.example", ip4("192.0.2.1"), 443, 1, [&](InspectionDecision d, const CertStack*)
                   {
                       decision = d;
                       called = true;
                   });

    EXPECT_TRUE(called);
    EXPECT_EQ(decision, InspectionDecision::Block); // cached value wins over policy
    EXPECT_TRUE(probe.calls.empty());
    EXPECT_EQ(engine.pendingCount(), 0u);
}

TEST_F(TlsDecisionEngineTest, ProbeSuccessAppliesPolicyAndFillsCache)
{
    MockProbeClient probe;
    DecisionCache cache;

    std::string policySni;
    bool policySawChain = false;
    TlsDecisionEngine engine(
        probe,
        cache,
        [&](nonstd::string_view sni, const CertStack* chain)
        {
            policySni = std::string(sni);
            policySawChain = chain != nullptr && sk_X509_num(const_cast<CertStack*>(chain)) > 0;
            return InspectionDecision::Mitm;
        });

    InspectionDecision decision = InspectionDecision::Bypass;
    const CertStack* chainView = nullptr;
    bool called = false;
    engine.request(
        "example.com",
        ip4("192.0.2.1"),
        443,
        7,
        [&](InspectionDecision d, const CertStack* chain)
        {
            decision = d;
            chainView = chain;
            called = true;
        });

    ASSERT_EQ(probe.calls.size(), 1u);
    EXPECT_EQ(probe.calls[0].sni, "example.com");
    EXPECT_EQ(probe.calls[0].ip, "192.0.2.1");
    EXPECT_EQ(probe.calls[0].port, 443);
    EXPECT_EQ(probe.calls[0].downstreamKey, 7u);
    EXPECT_EQ(engine.pendingCount(), 1u);
    EXPECT_FALSE(called); // asynchronous: nothing resolved yet

    ProbeResult result;
    result.status = ProbeResult::Status::Ok;
    result.chain = makeChain("CN=example.com");

    ASSERT_NO_THROW(probe.completeOldest(std::move(result)));

    EXPECT_TRUE(called);
    EXPECT_EQ(decision, InspectionDecision::Mitm);
    EXPECT_NE(chainView, nullptr);
    EXPECT_EQ(policySni, "example.com");
    EXPECT_TRUE(policySawChain);
    EXPECT_EQ(engine.pendingCount(), 0u);

    // The verdict is cached: a second request resolves without probing.
    called = false;
    engine.request("example.com", ip4("192.0.2.1"), 443, 8, [&](InspectionDecision d, const CertStack*)
                   {
                       decision = d;
                       called = true;
                   });
    EXPECT_TRUE(called);
    EXPECT_EQ(probe.calls.size(), 1u); // no new probe
}

TEST_F(TlsDecisionEngineTest, ConcurrentRequestsForSameSniAreDeduplicated)
{
    MockProbeClient probe;
    DecisionCache cache;
    TlsDecisionEngine engine(probe, cache, [](nonstd::string_view, const CertStack*) { return InspectionDecision::Mitm; });

    int resolved1 = 0;
    int resolved2 = 0;
    InspectionDecision lastDecision = InspectionDecision::Bypass;

    engine.request("shared.example", ip4("192.0.2.1"), 443, 1, [&](InspectionDecision d, const CertStack*)
                   {
                       lastDecision = d;
                       ++resolved1;
                   });
    engine.request("shared.example", ip4("192.0.2.1"), 443, 2, [&](InspectionDecision d, const CertStack*)
                   {
                       lastDecision = d;
                       ++resolved2;
                   });

    EXPECT_EQ(probe.calls.size(), 1u); // one probe for two requests
    EXPECT_EQ(engine.pendingCount(), 1u);

    ProbeResult result;
    result.status = ProbeResult::Status::Ok;
    result.chain = makeChain("CN=shared.example");
    probe.completeOldest(std::move(result));

    EXPECT_EQ(resolved1, 1);
    EXPECT_EQ(resolved2, 1);
    EXPECT_EQ(lastDecision, InspectionDecision::Mitm);
    EXPECT_EQ(engine.pendingCount(), 0u);
}

TEST_F(TlsDecisionEngineTest, ProbeFailureDefaultsToBypassAndIsCached)
{
    MockProbeClient probe;
    DecisionCache cache;
    TlsDecisionEngine engine(probe, cache, [](nonstd::string_view, const CertStack*) { return InspectionDecision::Mitm; });

    InspectionDecision decision = InspectionDecision::Mitm;
    const CertStack* chainView = reinterpret_cast<const CertStack*>(1);
    engine.request("broken.example", ip4("192.0.2.9"), 443, 1, [&](InspectionDecision d, const CertStack* chain)
                   {
                       decision = d;
                       chainView = chain;
                   });

    ProbeResult result;
    result.status = ProbeResult::Status::ConnectTimeout;
    probe.completeOldest(std::move(result));

    EXPECT_EQ(decision, InspectionDecision::Bypass);
    EXPECT_EQ(chainView, nullptr);

    // Failure is cached too: no re-probe while the entry is alive.
    engine.request("broken.example", ip4("192.0.2.9"), 443, 2, [](InspectionDecision, const CertStack*) {});
    EXPECT_EQ(probe.calls.size(), 1u);
}

TEST_F(TlsDecisionEngineTest, NoSniProbeResolvesNameFromLeafCn)
{
    MockProbeClient probe;
    DecisionCache cache;

    TlsDecisionEngine engine(
        probe,
        cache,
        [](nonstd::string_view sni, const CertStack*)
        { return sni == "resolved.example" ? InspectionDecision::Mitm : InspectionDecision::Bypass; });

    InspectionDecision decision = InspectionDecision::Bypass;
    engine.request("", ip4("198.51.100.7"), 443, 1, [&](InspectionDecision d, const CertStack*) { decision = d; });

    ASSERT_EQ(probe.calls.size(), 1u);
    EXPECT_TRUE(probe.calls[0].sni.empty());

    ProbeResult result;
    result.status = ProbeResult::Status::Ok;
    result.chain = makeChain("CN=resolved.example");
    probe.completeOldest(std::move(result));

    // Policy saw the CN resolved from the leaf certificate.
    EXPECT_EQ(decision, InspectionDecision::Mitm);

    // Cache is enriched under the resolved name: an SNI request hits it.
    int hits = 0;
    engine.request("resolved.example", ip4("198.51.100.7"), 443, 2, [&](InspectionDecision d, const CertStack*)
                   {
                       EXPECT_EQ(d, InspectionDecision::Mitm);
                       ++hits;
                   });
    EXPECT_EQ(hits, 1);

    // And under the original no-SNI key: an identical no-SNI request hits it.
    engine.request("", ip4("198.51.100.7"), 443, 3, [&](InspectionDecision d, const CertStack*)
                   {
                       EXPECT_EQ(d, InspectionDecision::Mitm);
                       ++hits;
                   });
    EXPECT_EQ(hits, 2);
    EXPECT_EQ(probe.calls.size(), 1u); // neither follow-up triggered a probe
}

TEST_F(TlsDecisionEngineTest, NoSniRequestsForDifferentServersProbeSeparately)
{
    MockProbeClient probe;
    DecisionCache cache;
    TlsDecisionEngine engine(probe, cache, [](nonstd::string_view, const CertStack*) { return InspectionDecision::Mitm; });

    engine.request("", ip4("192.0.2.1"), 443, 1, [](InspectionDecision, const CertStack*) {});
    engine.request("", ip4("192.0.2.2"), 443, 2, [](InspectionDecision, const CertStack*) {});
    engine.request("", ip4("192.0.2.1"), 8443, 3, [](InspectionDecision, const CertStack*) {});

    EXPECT_EQ(probe.calls.size(), 3u); // address:port identity, no shared verdict
    EXPECT_EQ(engine.pendingCount(), 3u);
}

TEST_F(TlsDecisionEngineTest, OkStatusWithoutChainStillResolves)
{
    MockProbeClient probe;
    DecisionCache cache;
    TlsDecisionEngine engine(probe, cache, [](nonstd::string_view, const CertStack* chain)
                             { return chain ? InspectionDecision::Mitm : InspectionDecision::Bypass; });

    InspectionDecision decision = InspectionDecision::Mitm;
    engine.request("chainless.example", ip4("192.0.2.5"), 443, 1, [&](InspectionDecision d, const CertStack*)
                   { decision = d; });

    ProbeResult result;
    result.status = ProbeResult::Status::Ok; // chain stays null
    probe.completeOldest(std::move(result));

    EXPECT_EQ(decision, InspectionDecision::Bypass);
}
