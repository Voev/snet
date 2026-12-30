#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <thread>

#include <snet/probe/probe_handle.hpp>

using namespace snet::probe;

namespace
{

class MockOwner final : public IProbeOwner
{
public:
    void finalizeProbe(void* session, uint32_t key) override
    {
        ++finalizeCount;
        lastSession = session;
        lastKey = key;
    }

    void abortProbe(void* session, uint32_t key) override
    {
        ++abortCount;
        lastSession = session;
        lastKey = key;
    }

    int finalizeCount{0};
    int abortCount{0};
    void* lastSession{nullptr};
    uint32_t lastKey{0};
};

ProbeHandle::Config fastTimers(std::chrono::milliseconds connect, std::chrono::milliseconds handshake)
{
    return ProbeHandle::Config{connect, handshake};
}

} // namespace

TEST(ProbeHandleTest, CompleteCallsFinalizeExactlyOnce)
{
    MockOwner owner;
    int session = 42;
    auto handle = std::make_shared<ProbeHandle>(&owner, &session, 7, ProbeHandle::Config{});

    handle->complete();
    handle->complete(); // second call must be a no-op

    EXPECT_EQ(owner.finalizeCount, 1);
    EXPECT_EQ(owner.abortCount, 0);
    EXPECT_EQ(owner.lastSession, &session);
    EXPECT_EQ(owner.lastKey, 7u);

    handle.reset(); // destructor after completion must not abort

    EXPECT_EQ(owner.abortCount, 0);
    EXPECT_EQ(owner.finalizeCount, 1);
}

TEST(ProbeHandleTest, DestructorWithoutCompletionAborts)
{
    MockOwner owner;
    int session = 1;

    {
        auto handle = std::make_shared<ProbeHandle>(&owner, &session, 3, ProbeHandle::Config{});
    }

    EXPECT_EQ(owner.abortCount, 1);
    EXPECT_EQ(owner.finalizeCount, 0);
    EXPECT_EQ(owner.lastSession, &session);
    EXPECT_EQ(owner.lastKey, 3u);
}

TEST(ProbeHandleTest, AbortIsIdempotentAndSurvivesDestructor)
{
    MockOwner owner;
    auto handle = std::make_shared<ProbeHandle>(&owner, nullptr, 5, ProbeHandle::Config{});

    handle->abort();
    handle->abort();
    handle->complete(); // after abort: no-op

    EXPECT_EQ(owner.abortCount, 1);
    EXPECT_EQ(owner.finalizeCount, 0);

    handle.reset();

    EXPECT_EQ(owner.abortCount, 1);
}

TEST(ProbeHandleTest, WatchdogAbortsWhenDeadlineExpires)
{
    MockOwner owner;
    auto handle = std::make_shared<ProbeHandle>(&owner, nullptr, 9, fastTimers(std::chrono::milliseconds(20),
                                                                                std::chrono::milliseconds(10)));

    handle->armTimers();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));

    EXPECT_EQ(owner.abortCount, 1); // watchdog fired
    EXPECT_EQ(owner.lastKey, 9u);

    handle->complete(); // already completed by the watchdog: no finalize
    EXPECT_EQ(owner.finalizeCount, 0);
}

TEST(ProbeHandleTest, CompletionCancelsWatchdog)
{
    MockOwner owner;
    auto handle = std::make_shared<ProbeHandle>(&owner, nullptr, 11, fastTimers(std::chrono::milliseconds(50),
                                                                                 std::chrono::milliseconds(50)));

    handle->armTimers();
    handle->complete();

    std::this_thread::sleep_for(std::chrono::milliseconds(250));

    EXPECT_EQ(owner.finalizeCount, 1);
    EXPECT_EQ(owner.abortCount, 0); // watchdog saw stop_ and exited
}

TEST(ProbeHandleTest, NullOwnerIsSafe)
{
    {
        auto handle = std::make_shared<ProbeHandle>(nullptr, nullptr, 0, ProbeHandle::Config{});
        handle->abort();
    }

    auto handle = std::make_shared<ProbeHandle>(nullptr, nullptr, 0, ProbeHandle::Config{});
    handle->complete();
    handle.reset();
    // No crash is the assertion.
}
