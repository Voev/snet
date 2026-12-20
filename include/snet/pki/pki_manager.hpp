#pragma once
#include <casket/server/generic_server.hpp>

#include <snet/pki/pki_cmd_dispatcher.hpp>
#include <snet/pki/storage_config.hpp>
#include <snet/pki/cert_manager.hpp>
#include <snet/pki/policy_manager.hpp>
#include <snet/pki/trusted_cert_manager.hpp>

#include <snet/crypto/cert_authority.hpp>

namespace snet::pki
{

class PKIManager final
{
public:
    explicit PKIManager(const StorageConfig& storageDir);

    ~PKIManager() noexcept = default;

    CommandResult<std::string> handleHelp();

    CommandResult<std::string> handleListPolicies();

    CommandResult<std::string> handlePolicyInfo(const casket::json::Object& params);

    CommandResult<std::string> handleCreatePolicy(const casket::json::Object& params);

    CommandResult<std::string> handleRemovePolicy(const casket::json::Object& params);

    CommandResult<std::string> handleEnablePolicy(const casket::json::Object& params);

    CommandResult<std::string> handleDisablePolicy(const casket::json::Object& params);

    CommandResult<std::string> handleGenerateKey(const casket::json::Object& params);

    CommandResult<std::string> handleGenerateSelfSignedCert(const casket::json::Object& params);

    CommandResult<std::string> handleGetCertRequest(const casket::json::Object& params);

    CommandResult<std::string> handleResignCert(const casket::json::Object& params);

    CommandResult<std::string> handleAddTrustedCert(const casket::json::Object& params);

    void registerCommands();

    bool processCommand(casket::Context<casket::UnixSocket>& ctx);

private:
    void loadEntity(const std::shared_ptr<Policy>& policy);

    void unloadEntity(const std::string& name);

private:
    const StorageConfig& storageConfig_;
    PKICommandDispatcher dispatcher_;
    std::unique_ptr<PolicyManager> policyManager_;
    std::unique_ptr<CertManager> certManager_;
    std::unique_ptr<TrustedCertManager> trustedCertManager_;
    std::map<std::string, std::shared_ptr<crypto::CertAuthority>> entities_;
};

} // namespace snet::pki