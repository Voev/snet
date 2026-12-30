
#include <snet/tls_ex/settings.hpp>
#include <snet/crypto/exception.hpp>

namespace snet::tls
{

static inline const SSL_METHOD* GetMethod(Side side)
{
    switch (side)
    {
    case Side::Client:
        return TLS_client_method();
    case Side::Server:
        return TLS_server_method();
    default:
        break;
    }
    return nullptr;
}

Settings::Settings(Side side)
    : ctx_(SSL_CTX_new(GetMethod(side)))
{
    crypto::ThrowIfFalse(ctx_, "context allocation error");
}

Settings::~Settings() noexcept
{
}

void Settings::loadPrivateKey(nonstd::string_view filename)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_use_PrivateKey_file(ctx_, filename.data(), SSL_FILETYPE_PEM));
}

void Settings::usePrivateKey(EVP_PKEY* privateKey)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_use_PrivateKey(ctx_, privateKey));
}

void Settings::loadCertificate(nonstd::string_view filename)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_use_certificate_file(ctx_, filename.data(), SSL_FILETYPE_PEM));
}

void Settings::useCertificate(X509* certificate)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_use_certificate(ctx_, certificate));
}

void Settings::setMaxVersion(const ProtocolVersion& version)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_set_max_proto_version(ctx_, version.code()));
}

void Settings::setMinVersion(const ProtocolVersion& version)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_set_min_proto_version(ctx_, version.code()));
}

void Settings::setVerifyCallback(VerifyMode mode, VerifyCallback callback) noexcept
{
    SSL_CTX_set_verify(ctx_, static_cast<int>(mode), callback);
}

void Settings::setMode(Mode mode)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_set_mode(ctx_, static_cast<long>(mode)));
}

void Settings::setSessionCacheMode(unsigned long mode)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_set_session_cache_mode(ctx_, static_cast<long>(mode)));
}

void Settings::setOptions(unsigned long options)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_set_options(ctx_, options));
}

void Settings::setGroupsList(nonstd::string_view groupsList)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_set1_groups_list(ctx_, groupsList.data()));
}

void Settings::setCipherList(nonstd::string_view cipherList)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_set_cipher_list(ctx_, cipherList.data()));
}

void Settings::setCipherSuites(nonstd::string_view cipherSuites)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_set_ciphersuites(ctx_, cipherSuites.data()));
}

void Settings::setSecurityLevel(SecurityLevel level) noexcept
{
    SSL_CTX_set_security_level(ctx_, static_cast<int>(level));
}

void ServerSettings::setDhAuto(bool enable)
{
    crypto::ThrowIfFalse(0 < SSL_CTX_set_dh_auto(ctx_, enable ? 1 : 0));
}

Connection Settings::createConnection() const
{
    return Connection(SSL_new(ctx_));
}

} // namespace snet::tls