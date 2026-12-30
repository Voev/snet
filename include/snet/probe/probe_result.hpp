#pragma once
#include <string>
#include <functional>

#include <snet/crypto/pointers.hpp>
#include <snet/tls/version.hpp>
#include <snet/tls/cipher_suite.hpp>

namespace snet::probe
{

/// Result of a single TLS probe.
struct ProbeResult
{
    /// Outcome of the probe.
    enum class Status
    {
        Ok,               ///< Handshake completed; chain captured.
        ConnectFailed,    ///< TCP connection could not be established.
        ConnectTimeout,   ///< TCP connect timed out.
        HandshakeTimeout, ///< TLS handshake timed out.
        TlsError,         ///< TLS protocol/handshake error.
        NoCertificate,    ///< Server presented no certificate.
        Cancelled,        ///< Probe was cancelled.
    };

    Status status{Status::ConnectFailed}; ///< Probe outcome.

    tls::ProtocolVersion version;                 ///< Negotiated TLS protocol version.
    const tls::CipherSuite* cipherSuite{nullptr}; ///< Negotiated cipher suite (nullptr if none).
    crypto::CertStack1Ptr chain; ///< Server certificate chain captured during handshake (owning, may be null).
};

using ProbeConnectionCallback = std::function<void(ProbeResult)>;

} // namespace snet::probe