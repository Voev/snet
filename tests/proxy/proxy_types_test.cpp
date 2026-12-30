#include <gtest/gtest.h>

#include <snet/proxy/proxy_types.hpp>

using namespace snet::proxy;
using snet::layers::PacketReason;
using snet::layers::PacketStatus;
using snet::layers::PacketVerdict;

TEST(ProxyTypesTest, VerdictFromPhaseTable)
{
    // Waiting/Probing: bytes stay in the rxRing until the decision is made;
    // only Waiting lets the original packet pass.
    EXPECT_EQ(verdictFromPhase(PairPhase::Waiting), PacketStatus::pass(PacketReason::Observed));
    EXPECT_EQ(verdictFromPhase(PairPhase::Probing), PacketStatus::drop(PacketReason::Probing));
    EXPECT_EQ(verdictFromPhase(PairPhase::Splice), PacketStatus::drop(PacketReason::Bypass));
    EXPECT_EQ(verdictFromPhase(PairPhase::Mitm), PacketStatus::drop(PacketReason::Hijacked));
    EXPECT_EQ(verdictFromPhase(PairPhase::Closed), PacketStatus::drop(PacketReason::Closed));

    static_assert(verdictFromPhase(PairPhase::Waiting) == PacketStatus::pass(PacketReason::Observed));
    static_assert(verdictFromPhase(PairPhase::Mitm) == PacketStatus::drop(PacketReason::Hijacked));
}

TEST(ProxyTypesTest, OnlyWaitingPasses)
{
    for (const auto phase :
         {PairPhase::Waiting, PairPhase::Probing, PairPhase::Splice, PairPhase::Mitm, PairPhase::Closed})
    {
        const auto status = verdictFromPhase(phase);
        if (phase == PairPhase::Waiting)
        {
            EXPECT_TRUE(status.passes()) << "phase " << static_cast<int>(phase);
        }
        else
        {
            EXPECT_TRUE(status.drops()) << "phase " << static_cast<int>(phase);
        }
        EXPECT_EQ(status.verdict, phase == PairPhase::Waiting ? PacketVerdict::Pass : PacketVerdict::Drop);
    }
}
