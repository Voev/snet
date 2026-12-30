#pragma once

#include <cstdint>

#include "proxy_pair.hpp"

namespace snet::proxy
{

struct ProxyContext
{
    static constexpr size_t MAX_INSTANCES = 1;

    ProxyPairPtr pair;

    /// Bytes already fed to pair.clientTls while parsing the ClientHello.
    /// The bytes themselves stay in the receive ring (never consumed);
    /// this counter only prevents feeding them to the TLS session twice.
    size_t tlsFedBytes{0};

    bool isDownstream{false};
    bool isUpstream{false};
    bool clientHelloParsed{false};

    uint32_t downstreamKey{0};
    uint32_t upstreamKey{0};

    snet::layers::IPAddress clientIP{};
    uint16_t                clientPort{0};
    snet::layers::IPAddress serverIP{};
    uint16_t                serverPort{0};


    [[nodiscard]] bool isObserving() const noexcept
    {
        if (!pair)
            return true;
        return pair->phase == PairPhase::Waiting
            || pair->phase == PairPhase::Probing;
    }

    [[nodiscard]] bool isAttached() const noexcept
    {
        if (!pair)
            return false;
        return pair->phase == PairPhase::Splice
            || pair->phase == PairPhase::Mitm;
    }

    [[nodiscard]] bool isSpliced() const noexcept
    {
        return pair && pair->phase == PairPhase::Splice;
    }

    [[nodiscard]] bool isMitm() const noexcept
    {
        return pair && pair->phase == PairPhase::Mitm;
    }

    [[nodiscard]] bool isClosed() const noexcept
    {
        return pair && pair->phase == PairPhase::Closed;
    }
};

} // namespace snet::proxy