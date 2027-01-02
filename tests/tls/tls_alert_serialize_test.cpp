#include <gtest/gtest.h>

#include <snet/tls/alert.hpp>

#include <system_error>

#include <casket/utils/exception.hpp>

using namespace snet::tls;

TEST(AlertCtorTest, FromIntCode)
{
    const Alert warning(0x0100); // level 1, close_notify
    EXPECT_FALSE(warning.isFatal());
    EXPECT_EQ(Alert::Description::CloseNotify, warning.description());
    EXPECT_TRUE(warning.isValid());

    const Alert fatal(0x0228); // level 2, handshake_failure
    EXPECT_TRUE(fatal.isFatal());
    EXPECT_EQ(Alert::Description::HandshakeFailure, fatal.description());

    EXPECT_THROW(Alert(-1), casket::RuntimeError);
    EXPECT_THROW(Alert(0x10000), casket::RuntimeError);
    EXPECT_THROW(Alert(0x0001), casket::RuntimeError); // level 0
    EXPECT_THROW(Alert(0x0301), casket::RuntimeError); // level 3
}

TEST(AlertCtorTest, FromSpan)
{
    const uint8_t bytes[] = {2, 80};
    const Alert alert(nonstd::span<const uint8_t>(bytes, 2));
    EXPECT_TRUE(alert.isFatal());
    EXPECT_EQ(Alert::Description::InternalError, alert.description());

    EXPECT_THROW(Alert(nonstd::span<const uint8_t>(bytes, 1)), casket::RuntimeError);
    EXPECT_THROW(Alert(nonstd::span<const uint8_t>(bytes, 3)), casket::RuntimeError);

    const uint8_t badLevel[] = {0, 80};
    EXPECT_THROW(Alert(nonstd::span<const uint8_t>(badLevel, 2)), casket::RuntimeError);
}

TEST(AlertSerializeTest, Serialize)
{
    const Alert fatal(Alert::Description::BadRecordMac, true);
    uint8_t out[2] = {};
    EXPECT_EQ(2u, fatal.serialize(nonstd::span<uint8_t>(out, 2)));
    EXPECT_EQ(2, out[0]);
    EXPECT_EQ(static_cast<uint8_t>(Alert::Description::BadRecordMac), out[1]);

    const Alert warning(Alert::Description::CloseNotify, false);
    EXPECT_EQ(2u, warning.serialize(nonstd::span<uint8_t>(out, 2)));
    EXPECT_EQ(1, out[0]);

    uint8_t tiny[1] = {};
    EXPECT_THROW(warning.serialize(nonstd::span<uint8_t>(tiny, 1)), casket::RuntimeError);

    const Alert invalid;
    EXPECT_THROW(invalid.serialize(nonstd::span<uint8_t>(out, 2)), casket::RuntimeError);
}

TEST(AlertSerializeTest, ToStringAllDescriptions)
{
    EXPECT_EQ("none", Alert().toString());

    struct Known { Alert::Description d; const char* name; };
    const Known known[] = {
        {Alert::Description::CloseNotify, "close_notify"},
        {Alert::Description::UnexpectedMessage, "unexpected_message"},
        {Alert::Description::BadRecordMac, "bad_record_mac"},
        {Alert::Description::DecryptionFailed, "decryption_failed"},
        {Alert::Description::RecordOverflow, "record_overflow"},
        {Alert::Description::DecompressionFailure, "decompression_failure"},
        {Alert::Description::HandshakeFailure, "handshake_failure"},
        {Alert::Description::NoCertificate, "no_certificate"},
        {Alert::Description::BadCertificate, "bad_certificate"},
        {Alert::Description::UnsupportedCertificate, "unsupported_certificate"},
        {Alert::Description::CertificateRevoked, "certificate_revoked"},
        {Alert::Description::CertificateExpired, "certificate_expired"},
        {Alert::Description::CertificateUnknown, "certificate_unknown"},
        {Alert::Description::IllegalParameter, "illegal_parameter"},
        {Alert::Description::UnknownCA, "unknown_ca"},
        {Alert::Description::AccessDenied, "access_denied"},
        {Alert::Description::DecodeError, "decode_error"},
        {Alert::Description::DecryptError, "decrypt_error"},
        {Alert::Description::ExportRestriction, "export_restriction"},
        {Alert::Description::ProtocolVersion, "protocol_version"},
        {Alert::Description::InsufficientSecurity, "insufficient_security"},
        {Alert::Description::InternalError, "internal_error"},
        {Alert::Description::InappropriateFallback, "inappropriate_fallback"},
        {Alert::Description::UserCanceled, "user_canceled"},
        {Alert::Description::NoRenegotiation, "no_renegotiation"},
        {Alert::Description::MissingExtension, "missing_extension"},
        {Alert::Description::UnsupportedExtension, "unsupported_extension"},
        {Alert::Description::CertificateUnobtainable, "certificate_unobtainable"},
        {Alert::Description::UnrecognizedName, "unrecognized_name"},
        {Alert::Description::BadCertificateStatusResponse, "bad_certificate_status_response"},
        {Alert::Description::BadCertificateHashValue, "bad_certificate_hash_value"},
        {Alert::Description::UnknownPSKIdentity, "unknown_psk_identity"},
        {Alert::Description::CertificateRequired, "certificate_required"},
        {Alert::Description::NoApplicationProtocol, "no_application_protocol"},
    };
    for (const auto& k : known)
        EXPECT_EQ(k.name, Alert(k.d, true).toString());

    // unassigned codes get the numeric fallback
    EXPECT_EQ("unknown_alert_3", Alert(static_cast<Alert::Description>(3), true).toString());
    EXPECT_EQ("unknown_alert_99", Alert(static_cast<Alert::Description>(99), true).toString());
}
