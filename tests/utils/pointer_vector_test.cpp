#include <gtest/gtest.h>

#include <snet/utils/pointer_vector.hpp>

#include <memory>
#include <stdexcept>

using snet::utils::PointerVector;

namespace
{

struct Plain
{
    explicit Plain(int vValue)
        : v(vValue)
    {
        ++alive;
    }
    Plain(const Plain& o)
        : v(o.v)
    {
        ++alive;
    }
    ~Plain()
    {
        --alive;
    }

    int v;
    inline static int alive = 0;
};

struct Poly
{
    explicit Poly(int vValue)
        : v(vValue)
    {
        ++alive;
    }
    Poly(const Poly& o)
        : v(o.v)
    {
        ++alive;
    }
    virtual ~Poly()
    {
        --alive;
    }
    virtual Poly* clone() const
    {
        return new Poly(*this);
    }

    int v;
    inline static int alive = 0;
};

} // namespace

TEST(PointerVectorTest, OwnershipAndAccessors)
{
    PointerVector<Plain> vec;
    EXPECT_EQ(0u, vec.size());

    vec.pushBack(new Plain(1));
    vec.pushBack(std::make_unique<Plain>(2));

    EXPECT_EQ(2u, vec.size());
    EXPECT_EQ(1, vec.front()->v);
    EXPECT_EQ(2, vec.back()->v);
    EXPECT_EQ(2, vec.at(1)->v);
    EXPECT_THROW(vec.at(5), std::out_of_range);

    EXPECT_THROW(vec.pushBack(static_cast<Plain*>(nullptr)), std::invalid_argument);
    EXPECT_THROW(vec.pushBack(std::unique_ptr<Plain>{}), std::invalid_argument);

    int sum = 0;
    for (const auto* p : vec)
        sum += p->v;
    EXPECT_EQ(3, sum);

    vec.clear();
    EXPECT_EQ(0u, vec.size());
    EXPECT_EQ(0, Plain::alive);
}

TEST(PointerVectorTest, EraseFreesElement)
{
    PointerVector<Plain> vec;
    vec.pushBack(new Plain(1));
    vec.pushBack(new Plain(2));

    auto it = vec.erase(vec.begin());
    EXPECT_EQ(1u, vec.size());
    EXPECT_EQ(1, Plain::alive);
    EXPECT_EQ(2, (*it)->v);

    auto detached = vec.getAndDetach(0u);
    EXPECT_EQ(0u, vec.size());
    ASSERT_NE(nullptr, detached.get());
    EXPECT_EQ(2, detached->v);
    EXPECT_EQ(1, Plain::alive);
}

TEST(PointerVectorTest, GetAndDetachShiftsIterator)
{
    PointerVector<Plain> vec;
    vec.pushBack(new Plain(1));
    vec.pushBack(new Plain(2));
    vec.pushBack(new Plain(3));

    auto it = vec.begin();
    auto first = vec.getAndDetach(it);
    EXPECT_EQ(1, first->v);
    ASSERT_EQ(2u, vec.size());
    EXPECT_EQ(2, (*it)->v); // iterator shifted to the following element

    it = vec.begin();
    auto second = vec.getAndDetach(it); // const-ref overload via copy
    EXPECT_EQ(2, second->v);
    EXPECT_EQ(1u, vec.size());
}

TEST(PointerVectorTest, DeepCopyNonPolymorphic)
{
    PointerVector<Plain> src;
    src.pushBack(new Plain(7));

    PointerVector<Plain> dst(src);
    EXPECT_EQ(2, Plain::alive);
    ASSERT_EQ(1u, dst.size());
    EXPECT_NE(src.front(), dst.front());
    EXPECT_EQ(7, dst.front()->v);

    PointerVector<Plain> assigned;
    assigned.pushBack(new Plain(1));
    assigned = src;
    EXPECT_EQ(3, Plain::alive); // src + dst + assigned; the old assigned element was freed
    EXPECT_EQ(7, assigned.front()->v);

    PointerVector<Plain> moved(std::move(dst));
    EXPECT_EQ(0u, dst.size());
    EXPECT_EQ(1u, moved.size());

    PointerVector<Plain> moveAssigned;
    moveAssigned = std::move(moved);
    EXPECT_EQ(0u, moved.size());
    EXPECT_EQ(1u, moveAssigned.size());
}

TEST(PointerVectorTest, DeepCopyUsesCloneForPolymorphicTypes)
{
    PointerVector<Poly> src;
    src.pushBack(new Poly(5));

    PointerVector<Poly> dst(src);

    EXPECT_EQ(2, Poly::alive);
    ASSERT_EQ(1u, dst.size());
    EXPECT_NE(src.front(), dst.front());
    EXPECT_EQ(5, dst.front()->v);
}

TEST(PointerVectorTest, DestructorFreesAll)
{
    {
        PointerVector<Plain> vec;
        vec.pushBack(new Plain(1));
        vec.pushBack(new Plain(2));
        EXPECT_EQ(2, Plain::alive);
    }
    EXPECT_EQ(0, Plain::alive);
}
