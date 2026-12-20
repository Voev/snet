#include <gtest/gtest.h>
#include <casket/json/schema.hpp>
#include <casket/json/json.hpp>

#include <memory>
#include <string>
#include <vector>

using namespace casket::json;

namespace {

std::string joinErrors(const std::vector<std::string>& errors)
{
    std::string s;
    for (const auto& e : errors)
        s += e + "\n";
    return s;
}

Value makeObject(std::initializer_list<std::pair<std::string, Value>> fields)
{
    Object obj;
    for (const auto& [k, v] : fields)
        obj.fields.emplace(k, v);
    return Value{std::move(obj)};
}

std::shared_ptr<Schema> makeGenKeySchema()
{
    auto s = Schema::create();

    s->add(TypedParamSpec<std::string>("name", "Policy name").required());
    s->add(TypedParamSpec<std::string>("alg", "Algorithm (rsa, ec, ed25519)")
               .required()
               .withAllowedValues({"rsa", "ec", "ed25519"}));
    s->add(TypedParamSpec<Integer>("props.rsa_bits", "RSA key size in bits")
               .withDefault(2048)
               .withRange<Integer>(1024, 8192));
    s->add(TypedParamSpec<std::string>("props.ec_curve", "EC curve name")
               .withDefault("secp256r1")
               .withAllowedValues({"secp256r1", "secp384r1", "secp521r1", "ed25519"}));
    s->add(TypedParamSpec<bool>("props.save_file", "Output file path")
               .withDefault(true));
    s->add(TypedParamSpec<std::string>("protect.password",
                                       "Password for key protection"));

    return s;
}

} // namespace

TEST(SchemaGenKey, MinimalValid)
{
    auto schema = makeGenKeySchema();

    auto root = makeObject({
        {"name", Value{"my-key"}},
        {"alg",  Value{"rsa"}},
    });

    std::vector<std::string> errors;
    EXPECT_TRUE(schema->validate(root, errors)) << joinErrors(errors);
}

TEST(SchemaGenKey, MissingRequired)
{
    auto schema = makeGenKeySchema();
    auto root = makeObject({});

    std::vector<std::string> errors;
    EXPECT_FALSE(schema->validate(root, errors));

    ASSERT_FALSE(errors.empty());
    std::string all = joinErrors(errors);

    EXPECT_NE(all.find("name"), std::string::npos);
    EXPECT_NE(all.find("alg"),  std::string::npos);
}

TEST(SchemaGenKey, InvalidAlgValue)
{
    auto schema = makeGenKeySchema();

    auto root = makeObject({
        {"name", Value{"my-key"}},
        {"alg",  Value{"dsa"}},
    });

    std::vector<std::string> errors;
    EXPECT_FALSE(schema->validate(root, errors));
    ASSERT_FALSE(errors.empty());

    std::string all = joinErrors(errors);
    EXPECT_NE(all.find("alg"), std::string::npos);
}

TEST(SchemaGenKey, RsaBitsOutOfRange)
{
    auto schema = makeGenKeySchema();

    auto props = makeObject({
        {"rsa_bits", Value{Integer{512}}},
    });
    auto root = makeObject({
        {"name",  Value{"my-key"}},
        {"alg",   Value{"rsa"}},
        {"props", std::move(props)},
    });

    std::vector<std::string> errors;
    EXPECT_FALSE(schema->validate(root, errors));
    ASSERT_FALSE(errors.empty());

    std::string all = joinErrors(errors);
    EXPECT_NE(all.find("props.rsa_bits"), std::string::npos);
}

TEST(SchemaGenKey, RsaBitsInRange)
{
    auto schema = makeGenKeySchema();

    auto props = makeObject({
        {"rsa_bits", Value{Integer{4096}}},
    });
    auto root = makeObject({
        {"name",  Value{"my-key"}},
        {"alg",   Value{"rsa"}},
        {"props", std::move(props)},
    });

    std::vector<std::string> errors;
    EXPECT_TRUE(schema->validate(root, errors)) << joinErrors(errors);
}

TEST(SchemaGenKey, InvalidEcCurve)
{
    auto schema = makeGenKeySchema();

    auto props = makeObject({
        {"ec_curve", Value{"brainpoolP256r1"}},
    });
    auto root = makeObject({
        {"name",  Value{"my-key"}},
        {"alg",   Value{"ec"}},
        {"props", std::move(props)},
    });

    std::vector<std::string> errors;
    EXPECT_FALSE(schema->validate(root, errors));

    std::string all = joinErrors(errors);
    EXPECT_NE(all.find("props.ec_curve"), std::string::npos);
}

TEST(SchemaGenKey, UnknownTopLevelParam)
{
    auto schema = makeGenKeySchema();

    auto root = makeObject({
        {"name", Value{"my-key"}},
        {"alg",  Value{"rsa"}},
        {"foo",  Value{"bar"}},
    });

    std::vector<std::string> errors;
    EXPECT_FALSE(schema->validate(root, errors));

    std::string all = joinErrors(errors);
    EXPECT_NE(all.find("foo"), std::string::npos);
}

TEST(SchemaGenKey, UnknownNestedParam)
{
    auto schema = makeGenKeySchema();

    auto props = makeObject({
        {"rsa_bits", Value{Integer{2048}}},
        {"mystery",  Value{"x"}},
    });
    auto root = makeObject({
        {"name",  Value{"my-key"}},
        {"alg",   Value{"rsa"}},
        {"props", std::move(props)},
    });

    std::vector<std::string> errors;
    EXPECT_FALSE(schema->validate(root, errors));

    std::string all = joinErrors(errors);
    EXPECT_NE(all.find("props.mystery"), std::string::npos);
}

TEST(SchemaGenKey, DefaultsApplied)
{
    auto schema = makeGenKeySchema();

    auto root = makeObject({
        {"name", Value{"my-key"}},
        {"alg",  Value{"rsa"}},
    });

    std::vector<std::string> errors;
    ASSERT_TRUE(schema->validate(root, errors)) << joinErrors(errors);

    auto* obj = root.get<Object>();
    ASSERT_NE(obj, nullptr);

    auto propsIt = obj->fields.find("props");
    ASSERT_NE(propsIt, obj->fields.end());
    auto* propsObj = propsIt->second.get<Object>();
    ASSERT_NE(propsObj, nullptr);

    auto rsaIt = propsObj->fields.find("rsa_bits");
    ASSERT_NE(rsaIt, propsObj->fields.end());
    ASSERT_TRUE(rsaIt->second.is<Integer>());
    EXPECT_EQ(*rsaIt->second.get<Integer>(), 2048);

    auto curveIt = propsObj->fields.find("ec_curve");
    ASSERT_NE(curveIt, propsObj->fields.end());
    ASSERT_TRUE(curveIt->second.is<std::string>());
    EXPECT_EQ(*curveIt->second.get<std::string>(), "secp256r1");

    auto saveIt = propsObj->fields.find("save_file");
    ASSERT_NE(saveIt, propsObj->fields.end());
    ASSERT_TRUE(saveIt->second.is<bool>());
    EXPECT_TRUE(*saveIt->second.get<bool>());
}

TEST(SchemaGenKey, OptionalPasswordAbsent)
{
    auto schema = makeGenKeySchema();

    auto protect = makeObject({});
    auto root = makeObject({
        {"name",    Value{"my-key"}},
        {"alg",     Value{"rsa"}},
        {"protect", std::move(protect)},
    });

    std::vector<std::string> errors;
    EXPECT_TRUE(schema->validate(root, errors)) << joinErrors(errors);
}

TEST(SchemaGenKey, OptionalPasswordPresent)
{
    auto schema = makeGenKeySchema();

    auto protect = makeObject({
        {"password", Value{"s3cr3t"}},
    });
    auto root = makeObject({
        {"name",    Value{"my-key"}},
        {"alg",     Value{"rsa"}},
        {"protect", std::move(protect)},
    });

    std::vector<std::string> errors;
    EXPECT_TRUE(schema->validate(root, errors)) << joinErrors(errors);
}

TEST(SchemaGenKey, WrongTypeForName)
{
    auto schema = makeGenKeySchema();

    auto root = makeObject({
        {"name", Value{Integer{123}}},
        {"alg",  Value{"rsa"}},
    });

    std::vector<std::string> errors;
    EXPECT_FALSE(schema->validate(root, errors));
    ASSERT_FALSE(errors.empty());
}

TEST(SchemaGenKey, RootNotObject)
{
    auto schema = makeGenKeySchema();

    Value root{std::string{"not-an-object"}};

    std::vector<std::string> errors;
    EXPECT_FALSE(schema->validate(root, errors));
    ASSERT_FALSE(errors.empty());
    EXPECT_NE(errors[0].find("Root must be an object"), std::string::npos);
}

TEST(SchemaGenKey, MissingRequiredAndUnknown)
{
    auto schema = makeGenKeySchema();

    auto root = makeObject({
        {"extra", Value{"x"}},
    });

    std::vector<std::string> errors;
    EXPECT_FALSE(schema->validate(root, errors));

    std::string all = joinErrors(errors);

    EXPECT_NE(all.find("Required parameters missing"), std::string::npos);
    EXPECT_NE(all.find("name"), std::string::npos);
    EXPECT_NE(all.find("alg"),  std::string::npos);
    EXPECT_NE(all.find("Unknown parameters"), std::string::npos);
    EXPECT_NE(all.find("extra"), std::string::npos);
}

TEST(SchemaGenKey, FullValid)
{
    auto schema = makeGenKeySchema();

    auto props = makeObject({
        {"rsa_bits",  Value{Integer{3072}}},
        {"ec_curve",  Value{"secp384r1"}},
        {"save_file", Value{false}},
    });
    auto protect = makeObject({
        {"password", Value{"p@ss"}},
    });
    auto root = makeObject({
        {"name",    Value{"full-key"}},
        {"alg",     Value{"ec"}},
        {"props",   std::move(props)},
        {"protect", std::move(protect)},
    });

    std::vector<std::string> errors;
    EXPECT_TRUE(schema->validate(root, errors)) << joinErrors(errors);
}

TEST(SchemaGenKey, SaveFileDefaultsToTrueWhenOmitted)
{
    auto schema = makeGenKeySchema();

    auto root = makeObject({
        {"name", Value{"my-key"}},
        {"alg",  Value{"rsa"}},
    });

    auto* objBefore = root.get<Object>();
    ASSERT_NE(objBefore, nullptr);
    EXPECT_EQ(objBefore->fields.find("props"), objBefore->fields.end())
        << "precondition: props must be absent before validate";

    std::vector<std::string> errors;
    ASSERT_TRUE(schema->validate(root, errors)) << joinErrors(errors);

    auto* params = root.get<Object>();
    ASSERT_NE(params, nullptr);

    auto saveFile = params->getNested<bool>(Path{"props", "save_file"}).value();
    EXPECT_TRUE(saveFile);
}