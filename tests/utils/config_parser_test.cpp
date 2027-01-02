#include <gtest/gtest.h>

#include <snet/config_parser/config_parser.hpp>

#include <cstdio>
#include <fstream>
#include <stdexcept>

namespace
{

class ConfigParserTest : public ::testing::Test
{
public:
    void write(const std::string& content)
    {
        path_ = "/tmp/opencode_snet_cfg_" + std::to_string(counter_++) + ".conf";
        std::ofstream f(path_);
        f << content;
    }

    ~ConfigParserTest() override
    {
        if (!path_.empty())
            std::remove(path_.c_str());
    }

    std::string path_;
    inline static int counter_ = 0;
};

} // namespace

TEST_F(ConfigParserTest, ParsesSectionsAndVariables)
{
    write("[general]\n"
          "# a comment\n"
          "\n"
          "  name = proxy-1  \n"
          "empty=\n"
          "multi=a=b\n"
          "[net]\n"
          "port=8443\n");

    ConfigParser::Instance().parse(path_);

    const auto sections = ConfigParser::Instance().getSections();
    const auto& general = sections.at("general");
    EXPECT_EQ("proxy-1", general.at("name"));
    EXPECT_EQ("", general.at("empty"));
    EXPECT_EQ("a=b", general.at("multi"));
    EXPECT_EQ("8443", sections.at("net").at("port"));
}

TEST_F(ConfigParserTest, VariablesBeforeAnySectionUseEmptySection)
{
    write("orphan=42\n");

    ConfigParser::Instance().parse(path_);

    EXPECT_EQ("42", ConfigParser::Instance().getSectionBody("").at("orphan"));
}

TEST_F(ConfigParserTest, UnknownSectionThrows)
{
    EXPECT_THROW(ConfigParser::Instance().getSectionBody("no_such_section"), std::out_of_range);
}

TEST_F(ConfigParserTest, MissingFileThrows)
{
    EXPECT_THROW(ConfigParser::Instance().parse("/nonexistent/path/snet.conf"), std::runtime_error);
}

TEST_F(ConfigParserTest, MalformedLinesThrow)
{
    write("[unclosed\n");
    EXPECT_THROW(ConfigParser::Instance().parse(path_), std::runtime_error);

    write("no-equals-here\n");
    EXPECT_THROW(ConfigParser::Instance().parse(path_), std::runtime_error);

    write("=novar\n");
    EXPECT_THROW(ConfigParser::Instance().parse(path_), std::runtime_error);
}

TEST_F(ConfigParserTest, DuplicateKeyThrows)
{
    write("[dup]\nk=1\nk=2\n");
    EXPECT_THROW(ConfigParser::Instance().parse(path_), std::runtime_error);
}

TEST_F(ConfigParserTest, ParseAccumulatesAcrossCalls)
{
    write("[acc_a]\nx=1\n");
    ConfigParser::Instance().parse(path_);

    write("[acc_b]\ny=2\n");
    ConfigParser::Instance().parse(path_);

    const auto sections = ConfigParser::Instance().getSections();
    // parse() never clears previously parsed state: both files are present
    EXPECT_EQ(1u, sections.count("acc_a"));
    EXPECT_EQ(1u, sections.count("acc_b"));
}
