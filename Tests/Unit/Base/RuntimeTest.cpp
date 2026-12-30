// 运行时支撑的单元测试：放置构造、全局 new 与 delete。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Runtime.h"

namespace {
// 记录析构次数的全局变量
int destroyCount = 0;

// 有构造函数的结构体，用于核对放置构造
struct Sample {
    int first;
    int second;
    Sample(int firstValue, int secondValue) : first(firstValue), second(secondValue) {}
};

// 带虚析构函数的基类
struct BaseShape {
    virtual ~BaseShape()
    {
    }
};

// 派生类：析构时累加计数
struct CountedShape : BaseShape {
    int* counter;
    explicit CountedShape(int* destroyCounter) : counter(destroyCounter) {}
    ~CountedShape() override
    {
        ++(*counter);
    }
};
}

TEST_CASE(RuntimePlacementNew)
{
    alignas(Sample) unsigned char storage[sizeof(Sample)];
    Sample* sample = new (storage) Sample(11, 22);
    CHECK_INT(11, sample->first);
    CHECK_INT(22, sample->second);
    sample->~Sample();
}

TEST_CASE(RuntimeNewDeleteVirtual)
{
    destroyCount = 0;
    BaseShape* shape = new CountedShape(&destroyCount);
    delete shape;
    CHECK_INT(1, destroyCount);
}

TEST_CASE(RuntimeNewArray)
{
    int* values = new int[4];
    for (int index = 0; index < 4; ++index) {
        values[index] = index;
    }
    for (int index = 0; index < 4; ++index) {
        CHECK_INT(index, values[index]);
    }
    delete[] values;
}
