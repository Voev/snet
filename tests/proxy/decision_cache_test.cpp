#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include <openssl/x509.h>

#include <snet/proxy/decision_cache.hpp>

using namespace snet;
using namespace snet::proxy;

namespace
{

crypto::CertStack1Ptr makeEmptyStack()
{
    return crypto::CertStack1Ptr(sk_X509_new_null());
}

} // namespace

TEST(DecisionCacheTest, LookupMissOnEmptyCache)
{
    DecisionCache cache;

    EXPECT_FALSE(cache.lookup("example.com").has_value());
    EXPECT_EQ(cache.size(), 0u);
}

TEST(DecisionCacheTest, StoreThenLookupHit)
{
    DecisionCache cache;
    auto chain = makeEmptyStack();
    const CertStack* chainView = chain.get();

    cache.store("example.com", InspectionDecision::Mitm, std::move(chain));

    const auto hit = cache.lookup("example.com");
    ASSERT_TRUE(hit.has_value());
    EXPECT_EQ(hit->decision, InspectionDecision::Mitm);
    EXPECT_EQ(hit->chain, chainView);
    EXPECT_EQ(cache.size(), 1u);
}

TEST(DecisionCacheTest, StoreWithoutChainYieldsNullView)
{
    DecisionCache cache;

    cache.store("bypass.example", InspectionDecision::Bypass);

    const auto hit = cache.lookup("bypass.example");
    ASSERT_TRUE(hit.has_value());
    EXPECT_EQ(hit->decision, InspectionDecision::Bypass);
    EXPECT_EQ(hit->chain, nullptr);
}

TEST(DecisionCacheTest, DifferentSniIsNotAHIT)
{
    DecisionCache cache;

    cache.store("a.example", InspectionDecision::Mitm);

    EXPECT_FALSE(cache.lookup("b.example").has_value());
}

TEST(DecisionCacheTest, EntryExpiresAfterTtl)
{
    DecisionCache cache(DecisionCache::Config{std::chrono::milliseconds(20), 100});

    cache.store("expiring.example", InspectionDecision::Mitm);
    EXPECT_TRUE(cache.lookup("expiring.example").has_value());

    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    EXPECT_FALSE(cache.lookup("expiring.example").has_value());
}

TEST(DecisionCacheTest, StoreOverwritesDecisionAndTtl)
{
    DecisionCache cache(DecisionCache::Config{std::chrono::milliseconds(50), 100});

    cache.store("rw.example", InspectionDecision::Mitm);
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
    cache.store("rw.example", InspectionDecision::Bypass);

    std::this_thread::sleep_for(std::chrono::milliseconds(35));

    // The first TTL has passed, but the re-store refreshed it.
    const auto hit = cache.lookup("rw.example");
    ASSERT_TRUE(hit.has_value());
    EXPECT_EQ(hit->decision, InspectionDecision::Bypass);
}

TEST(DecisionCacheTest, CapacityOverflowClearsMap)
{
    DecisionCache cache(DecisionCache::Config{std::chrono::seconds(300), 2});

    cache.store("one.example", InspectionDecision::Mitm);
    cache.store("two.example", InspectionDecision::Mitm);
    ASSERT_EQ(cache.size(), 2u);

    // Third distinct key at capacity: the cache drops everything and keeps
    // only the new entry.
    cache.store("three.example", InspectionDecision::Bypass);
    EXPECT_EQ(cache.size(), 1u);
    EXPECT_FALSE(cache.lookup("one.example").has_value());
    EXPECT_FALSE(cache.lookup("two.example").has_value());
    EXPECT_TRUE(cache.lookup("three.example").has_value());
}

TEST(DecisionCacheTest, OverwritingExistingKeyAtCapacityDoesNotClear)
{
    DecisionCache cache(DecisionCache::Config{std::chrono::seconds(300), 2});

    cache.store("one.example", InspectionDecision::Mitm);
    cache.store("two.example", InspectionDecision::Mitm);

    cache.store("one.example", InspectionDecision::Bypass);

    EXPECT_EQ(cache.size(), 2u);
    const auto hit = cache.lookup("one.example");
    ASSERT_TRUE(hit.has_value());
    EXPECT_EQ(hit->decision, InspectionDecision::Bypass);
}

TEST(DecisionCacheTest, ClearEmptiesCache)
{
    DecisionCache cache;

    cache.store("a.example", InspectionDecision::Mitm);
    cache.store("b.example", InspectionDecision::Bypass);
    cache.clear();

    EXPECT_EQ(cache.size(), 0u);
    EXPECT_FALSE(cache.lookup("a.example").has_value());
}

TEST(DecisionCacheTest, ConcurrentStoreAndLookup)
{
    DecisionCache cache;

    constexpr int kThreads = 4;
    constexpr int kIterations = 200;

    std::vector<std::thread> producers;
    for (int t = 0; t < kThreads; ++t)
    {
        producers.emplace_back(
            [t, &cache]
            {
                for (int i = 0; i < kIterations; ++i)
                    cache.store("sni" + std::to_string(t % 2) + ".example", InspectionDecision::Mitm);
            });
    }

    std::vector<std::thread> readers;
    for (int t = 0; t < kThreads; ++t)
    {
        readers.emplace_back(
            [&cache]
            {
                for (int i = 0; i < kIterations; ++i)
                {
                    if (auto hit = cache.lookup("sni0.example"))
                    {
                        EXPECT_NE(hit->decision, InspectionDecision::Block);
                    }
                }
            });
    }

    for (auto& th : producers)
        th.join();
    for (auto& th : readers)
        th.join();

    EXPECT_LE(cache.size(), 2u);
}
