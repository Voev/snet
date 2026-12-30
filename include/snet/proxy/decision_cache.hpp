#pragma once

#include <chrono>
#include <optional>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>

#include <snet/crypto/pointers.hpp>

#include "proxy_types.hpp"

namespace snet::proxy
{

class DecisionCache
{
public:
    struct Config
    {
        std::chrono::milliseconds ttl{std::chrono::seconds(300)};
        size_t maxEntries{100000};
    };

    /// A cached verdict together with the certificate chain it was based on.
    /// The chain is owned by the cache; the raw view is valid as long as
    /// the entry lives (or is kept alive by a concurrent store caller).
    struct CachedDecision
    {
        InspectionDecision decision{InspectionDecision::Bypass};
        const CertStack* chain{nullptr};
    };

    DecisionCache()
        : DecisionCache(Config{})
    {
    }

    explicit DecisionCache(Config cfg)
        : cfg_(cfg)
    {
    }

    std::optional<CachedDecision> lookup(const std::string& sni) const
    {
        const auto now = std::chrono::steady_clock::now();

        std::shared_lock lock(mtx_);
        const auto it = map_.find(sni);
        if (it == map_.end())
            return std::nullopt;
        if (it->second.expires < now)
            return std::nullopt;
        return CachedDecision{it->second.decision, it->second.chain.get()};
    }

    void store(const std::string& sni, InspectionDecision d, crypto::CertStack1Ptr chain = nullptr)
    {
        std::unique_lock lock(mtx_);

        if (map_.size() >= cfg_.maxEntries && map_.find(sni) == map_.end())
        {
            map_.clear();
        }

        map_[std::string(sni)] = Entry{d, std::move(chain), std::chrono::steady_clock::now() + cfg_.ttl};
    }

    void clear()
    {
        std::unique_lock lock(mtx_);
        map_.clear();
    }

    size_t size() const
    {
        std::shared_lock lock(mtx_);
        return map_.size();
    }

private:
    struct Entry
    {
        InspectionDecision decision;
        crypto::CertStack1Ptr chain;
        std::chrono::steady_clock::time_point expires;
    };

    Config cfg_;
    mutable std::shared_mutex mtx_;
    std::unordered_map<std::string, Entry> map_;
};

} // namespace snet::proxy