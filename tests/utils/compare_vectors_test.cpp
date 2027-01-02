#include <gtest/gtest.h>

#include <string>

#include <snet/utils/compare_vectors.hpp>

using snet::utils::CompareVectors;

namespace
{

bool contains(const std::string& haystack, const std::string& needle)
{
    return haystack.find(needle) != std::string::npos;
}

} // namespace

TEST(CompareVectorsTest, Identical)
{
    std::vector<uint8_t> v1 = {1, 2, 3};
    std::vector<uint8_t> v2 = {1, 2, 3};

    EXPECT_EQ("Vectors are identical\n", CompareVectors(v1, v2));
}

TEST(CompareVectorsTest, BothEmpty)
{
    EXPECT_EQ("Vectors are identical\n", CompareVectors({}, {}));
}

TEST(CompareVectorsTest, MiddleDifferenceTable)
{
    std::vector<uint8_t> v1 = {1, 2, 3};
    std::vector<uint8_t> v2 = {1, 0x09, 3};

    const std::string out = CompareVectors(v1, v2);

    EXPECT_TRUE(contains(out, "First difference at position: 1"));
    EXPECT_TRUE(contains(out, "Position | Vector 1 | Vector 2"));
    EXPECT_TRUE(contains(out, "0x02"));
    EXPECT_TRUE(contains(out, "0x09"));
    EXPECT_TRUE(contains(out, "<<< DIFFERENCE"));
    EXPECT_FALSE(contains(out, "differ in size"));
}

TEST(CompareVectorsTest, SizeOnlyDifference)
{
    std::vector<uint8_t> v1 = {1, 2, 3};
    std::vector<uint8_t> v2 = {1, 2, 3, 4, 5};

    const std::string out = CompareVectors(v1, v2);

    EXPECT_TRUE(contains(out, "Vectors differ in size: 3 vs 5"));
    EXPECT_TRUE(contains(out, "First difference at position: 3"));
    EXPECT_TRUE(contains(out, "Extra bytes in vector 2"));
    EXPECT_TRUE(contains(out, "0x04"));
    EXPECT_TRUE(contains(out, "0x05"));
}

TEST(CompareVectorsTest, FirstVectorLonger)
{
    std::vector<uint8_t> v1 = {1, 2, 3};
    std::vector<uint8_t> v2 = {1, 2};

    const std::string out = CompareVectors(v1, v2);

    EXPECT_TRUE(contains(out, "Vectors differ in size: 3 vs 2"));
    EXPECT_TRUE(contains(out, "Extra bytes in vector 1"));
}

TEST(CompareVectorsTest, ContextWindowAroundDifference)
{
    std::vector<uint8_t> v1(20, 0xAA);
    std::vector<uint8_t> v2(20, 0xAA);
    v2[10] = 0xBB;

    const std::string out = CompareVectors(v1, v2);

    EXPECT_TRUE(contains(out, "First difference at position: 10"));
    // table covers positions 5..15; the first row keeps space padding, but
    // setfill('0') from the hex output is never reset, so every subsequent
    // position is zero-padded (cosmetic bug, see report)
    EXPECT_TRUE(contains(out, "      5 | 0xaa"));
    EXPECT_TRUE(contains(out, "0000010 | 0xaa | 0xbb  <<< DIFFERENCE"));
}
