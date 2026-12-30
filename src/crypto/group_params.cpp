#include <unordered_map>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/dh.h>
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#endif

#include <casket/utils/exception.hpp>

#include <snet/crypto/asymm_key.hpp>
#include <snet/crypto/crypto_manager.hpp>
#include <snet/crypto/group_params.hpp>
#include <snet/crypto/pointers.hpp>
#include <snet/crypto/exception.hpp>

#include <snet/tls/cipher_suite_manager.hpp>

namespace snet::crypto
{

struct GroupParamInfo
{
    const char* algorithm{nullptr};
    const char* groupName{nullptr};
};

// clang-format off
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
static std::unordered_map<GroupParams::Code, GroupParamInfo> gGroupParams{
    {GroupParams::SECP256R1, {"EC", SN_secp256k1}},
    {GroupParams::SECP384R1, {"EC", SN_secp384r1}},
    {GroupParams::SECP521R1, {"EC", SN_secp521r1}},
    {GroupParams::BRAINPOOL256R1, {"EC", SN_brainpoolP256r1}},
    {GroupParams::BRAINPOOL384R1, {"EC", SN_brainpoolP384r1}},
    {GroupParams::BRAINPOOL512R1, {"EC", SN_brainpoolP512r1}},
    {GroupParams::X25519, {"X25519", nullptr}},
    {GroupParams::X448, {"X448", nullptr}},
    {GroupParams::FFDHE_2048, {"DH", SN_ffdhe2048}},
    {GroupParams::FFDHE_3072, {"DH", SN_ffdhe3072}},
    {GroupParams::FFDHE_4096, {"DH", SN_ffdhe4096}},
    {GroupParams::FFDHE_6144, {"DH", SN_ffdhe6144}},
    {GroupParams::FFDHE_8192, {"DH", SN_ffdhe8192}},
};
#else
static std::unordered_map<GroupParams::Code, GroupParamInfo> gGroupParams{
    {GroupParams::SECP256R1, {SN_X9_62_id_ecPublicKey, SN_secp256k1}},
    {GroupParams::SECP384R1, {SN_X9_62_id_ecPublicKey, SN_secp384r1}},
    {GroupParams::SECP521R1, {SN_X9_62_id_ecPublicKey, SN_secp521r1}},
    {GroupParams::BRAINPOOL256R1, {SN_X9_62_id_ecPublicKey, SN_brainpoolP256r1}},
    {GroupParams::BRAINPOOL384R1, {SN_X9_62_id_ecPublicKey, SN_brainpoolP384r1}},
    {GroupParams::BRAINPOOL512R1, {SN_X9_62_id_ecPublicKey, SN_brainpoolP512r1}},
    {GroupParams::X25519, {SN_X25519, nullptr}},
    {GroupParams::X448, {SN_X448, nullptr}},
    {GroupParams::FFDHE_2048, {LN_dhKeyAgreement, SN_ffdhe2048}},
    {GroupParams::FFDHE_3072, {LN_dhKeyAgreement, SN_ffdhe3072}},
    {GroupParams::FFDHE_4096, {LN_dhKeyAgreement, SN_ffdhe4096}},
    {GroupParams::FFDHE_6144, {LN_dhKeyAgreement, SN_ffdhe6144}},
    {GroupParams::FFDHE_8192, {LN_dhKeyAgreement, SN_ffdhe8192}},
};
#endif
// clang-format on

const std::vector<GroupParams>& GroupParams::getSupported()
{
    static std::vector<GroupParams> gSupportedGroups = {
        GroupParams(GroupParams::X25519),
        GroupParams(GroupParams::X448),
        GroupParams(GroupParams::SECP256R1),
        GroupParams(GroupParams::SECP384R1),
        GroupParams(GroupParams::SECP521R1),
        GroupParams(GroupParams::BRAINPOOL256R1),
        GroupParams(GroupParams::BRAINPOOL384R1),
        GroupParams(GroupParams::BRAINPOOL512R1),
    };
    return gSupportedGroups;
}

const char* GroupParams::toString() const noexcept
{
    switch (code_)
    {
    case GroupParams::Code::SECP256R1:
        return "prime256v1"; // P-256
    case GroupParams::Code::SECP384R1:
        return "secp384r1"; // P-384
    case GroupParams::Code::SECP521R1:
        return "secp521r1"; // P-521
    case GroupParams::Code::BRAINPOOL256R1:
        return "brainpoolP256r1";
    case GroupParams::BRAINPOOL384R1:
        return "brainpoolP384r1";
    case GroupParams::BRAINPOOL512R1:
        return "brainpoolP512r1";
    case GroupParams::X25519:
        return "X25519";
    case GroupParams::X448:
        return "X448";

    case GroupParams::FFDHE_2048:
        return "ffdhe2048";
    case GroupParams::FFDHE_3072:
        return "ffdhe3072";
    case GroupParams::FFDHE_4096:
        return "ffdhe4096";
    case GroupParams::FFDHE_6144:
        return "ffdhe6144";
    case GroupParams::FFDHE_8192:
        return "ffdhe8192";

    default:
        return nullptr;
    }
}

GroupParams GroupParams::fromString(nonstd::string_view str) noexcept
{
    if (str == "prime256v1" || str == "P-256" || str == "secp256r1")
        return GroupParams(GroupParams::Code::SECP256R1);
    if (str == "secp384r1" || str == "P-384")
        return GroupParams(GroupParams::Code::SECP384R1);
    if (str == "secp521r1" || str == "P-521")
        return GroupParams(GroupParams::Code::SECP521R1);
    if (str == "brainpoolP256r1")
        return GroupParams(GroupParams::Code::BRAINPOOL256R1);
    if (str == "brainpoolP384r1")
        return GroupParams(GroupParams::Code::BRAINPOOL384R1);
    if (str == "brainpoolP512r1")
        return GroupParams(GroupParams::Code::BRAINPOOL512R1);
    if (str == "X25519")
        return GroupParams(GroupParams::Code::X25519);
    if (str == "X448")
        return GroupParams(GroupParams::Code::X448);
    if (str == "ffdhe2048")
        return GroupParams(GroupParams::Code::FFDHE_2048);
    if (str == "ffdhe3072")
        return GroupParams(GroupParams::Code::FFDHE_3072);
    if (str == "ffdhe4096")
        return GroupParams(GroupParams::Code::FFDHE_4096);
    if (str == "ffdhe6144")
        return GroupParams(GroupParams::Code::FFDHE_6144);
    if (str == "ffdhe8192")
        return GroupParams(GroupParams::Code::FFDHE_8192);
    else
        return GroupParams(GroupParams::Code::NONE);
}

KeyPtr GroupParams::generateParams(const GroupParams groupParams)
{
    auto param = gGroupParams.find(groupParams.code());
    casket::ThrowIfTrue(param == gGroupParams.end(), "Unsupported group parameters");

    auto ctx = CryptoManager::getInstance().createKeyContext(param->second.algorithm);
    ThrowIfFalse(0 < EVP_PKEY_paramgen_init(ctx));

    if (groupParams.isEcdhNamedCurve())
    {
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
        ThrowIfFalse(0 < EVP_PKEY_CTX_set_group_name(ctx, param->second.groupName));
#else
        ThrowIfFalse(0 < EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, OBJ_sn2nid(param->second.groupName)));
#endif
    }
    else if (groupParams.isDhNamedGroup())
    {
        // RFC 7919 named groups: return the predefined parameters instead of
        // generating fresh (slow and non-standard) ones.
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
        ThrowIfFalse(0 < EVP_PKEY_CTX_set_group_name(ctx, param->second.groupName));
#else
        ThrowIfFalse(0 < EVP_PKEY_CTX_set_dh_nid(ctx, OBJ_sn2nid(param->second.groupName)));
#endif
    }

    Key* params{nullptr};
    ThrowIfFalse(0 < EVP_PKEY_paramgen(ctx, &params));
    return KeyPtr{params};
}

KeyPtr GroupParams::generateKeyByParams(const GroupParams groupParams)
{
    auto param = gGroupParams.find(groupParams.code());
    casket::ThrowIfTrue(param == gGroupParams.end(), "Unsupported group parameters");

    if (groupParams.isDhNamedGroup())
    {
        auto params = generateParams(groupParams);
        return generateKeyByParams(params);
    }

    auto ctx = CryptoManager::getInstance().createKeyContext(param->second.algorithm);
    ThrowIfFalse(0 < EVP_PKEY_keygen_init(ctx));

    if (groupParams.isEcdhNamedCurve())
    {
#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
        ThrowIfFalse(0 < EVP_PKEY_CTX_set_group_name(ctx, param->second.groupName));
#else
        ThrowIfFalse(0 < EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, OBJ_sn2nid(param->second.groupName)));
#endif
    }

    Key* pkey{nullptr};
    ThrowIfFalse(0 < EVP_PKEY_keygen(ctx, &pkey));
    return KeyPtr{pkey};
}

KeyPtr GroupParams::generateKeyByParams(Key* params)
{
    Key* pkey{nullptr};
    auto ctx = CryptoManager::getInstance().createKeyContext(params);
    ThrowIfFalse(0 < EVP_PKEY_keygen_init(ctx));
    ThrowIfFalse(0 < EVP_PKEY_keygen(ctx, &pkey));
    return KeyPtr{pkey};
}

KeyPtr GroupParams::generateDhParams(nonstd::span<const uint8_t> prime, nonstd::span<const uint8_t> generator)
{
    casket::ThrowIfTrue(prime.empty() || generator.empty(), "Empty DH parameters");

#if (OPENSSL_VERSION_NUMBER >= 0x30000000L)
    auto ctx = CryptoManager::getInstance().createKeyContext("DH");
    ThrowIfFalse(0 < EVP_PKEY_fromdata_init(ctx));

    BIGNUM* p = BN_bin2bn(prime.data(), prime.size(), nullptr);
    ThrowIfTrue(p == nullptr);
    BIGNUM* g = BN_bin2bn(generator.data(), generator.size(), nullptr);
    ThrowIfTrue(g == nullptr);

    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    ThrowIfTrue(bld == nullptr);
    ThrowIfFalse(0 < OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_P, p));
    ThrowIfFalse(0 < OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_G, g));

    OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
    ThrowIfTrue(params == nullptr);

    Key* pkey{nullptr};
    const int fromDataResult = EVP_PKEY_fromdata(ctx, &pkey, OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS, params);

    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_free(p);
    BN_free(g);

    ThrowIfFalse(0 < fromDataResult);
    return KeyPtr{pkey};
#else  /// ^(OPENSSL_VERSION_NUMBER >= 0x30000000L)
    DH* dh = DH_new();
    ThrowIfTrue(dh == nullptr);

    BIGNUM* p = BN_bin2bn(prime.data(), prime.size(), nullptr);
    ThrowIfTrue(p == nullptr);
    BIGNUM* g = BN_bin2bn(generator.data(), generator.size(), nullptr);
    ThrowIfTrue(g == nullptr);

    if (DH_set0_pqg(dh, p, nullptr, g) != 1)
    {
        BN_free(p);
        BN_free(g);
        DH_free(dh);
        casket::ThrowIfFalse(false, "Failed to set DH parameters");
    }

    Key* pkey = EVP_PKEY_new();
    ThrowIfTrue(pkey == nullptr);

    if (EVP_PKEY_assign_DH(pkey, dh) != 1)
    {
        DH_free(dh);
        EVP_PKEY_free(pkey);
        casket::ThrowIfFalse(false, "Failed to assign DH key");
    }

    return KeyPtr{pkey};
#endif /// !(OPENSSL_VERSION_NUMBER >= 0x30000000L)
}

size_t GroupParams::deriveSecret(Key* privateKey, Key* publicKey, bool isTLSv3, nonstd::span<uint8_t> out)
{
    size_t secretLength{0};

    auto ctx = CryptoManager::getInstance().createKeyContext(privateKey);
    crypto::ThrowIfFalse(0 < EVP_PKEY_derive_init(ctx));
    crypto::ThrowIfFalse(0 < EVP_PKEY_derive_set_peer(ctx, publicKey));
    crypto::ThrowIfFalse(0 < EVP_PKEY_derive(ctx, nullptr, &secretLength));
    crypto::ThrowIfTrue(secretLength > out.size(), "Derived secret does not fit into the output buffer");

    if (isTLSv3 && AsymmKey::isAlgorithm(privateKey, "DH"))
    {
        crypto::ThrowIfFalse(0 < EVP_PKEY_CTX_set_dh_pad(ctx, 1));
    }

    crypto::ThrowIfFalse(0 < EVP_PKEY_derive(ctx, out.data(), &secretLength));

    return secretLength;
}

} // namespace snet::crypto