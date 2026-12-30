// 平台测试辅助程序：根据首个参数执行 echo、exit、error、sleep、arguments 或 child 行为。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/TextView.h"
#include "Platform/ChildProcess.h"
#include "Platform/Host.h"
#include "Platform/LineReader.h"
#include "Platform/Stream.h"
#include "Platform/Thread.h"

#include <stdint.h>

namespace {

// 向流写出一行文本并附加换行
bool WriteLineToStream(Platform::Stream stream, Base::TextView text)
{
    return Platform::WriteStream(stream, text.data, text.length) && Platform::WriteStream(stream, "\n", 1);
}

// 运行 echo 模式：逐行读标准输入并原样写回
int RunEcho()
{
    Platform::LineReader reader(Platform::StandardInput(), 512 * 1024);
    Platform::Stream output = Platform::StandardOutput();
    Base::TextView line;
    for (;;) {
        Platform::ReadResult result = reader.ReadLine(line);
        if (result == Platform::ReadResult::LINE) {
            if (!WriteLineToStream(output, line)) {
                return 1;
            }
            continue;
        }
        if (result == Platform::ReadResult::END) {
            return 0;
        }
        return 1;
    }
}

// 运行 sleep 模式：睡眠 60 秒
int RunSleep()
{
    Platform::Event neverSet(true);
    (void)neverSet.Wait(60000);
    return 0;
}

// 运行 child 模式：启动子进程 sleep，输出 ready 后睡眠 60 秒
int RunChild(Base::Arena& arena, Base::TextView selfPath)
{
    Base::Array<Base::TextView> args(arena);
    if (!args.Push(selfPath).IsOk() || !args.Push(Base::TextView{"sleep", 5}).IsOk()) {
        return 1;
    }
    Platform::ChildProcess child;
    if (!child.Start(args).IsOk()) {
        return 1;
    }
    (void)WriteLineToStream(Platform::StandardOutput(), Base::TextView{"ready", 5});
    Platform::Event neverSet(true);
    (void)neverSet.Wait(60000);
    child.Close();
    return 0;
}

}

// 平台测试辅助程序入口
int main(int argumentCount, char** argumentValues)
{
    Base::Arena arena(4096, 262144);
    Base::Array<Base::TextView> arguments(arena);
    if (!Platform::ReadArguments(arena, argumentCount, argumentValues, arguments).IsOk()) {
        return 1;
    }
    if (arguments.Count() == 0) {
        return 1;
    }

    Base::TextView mode = arguments.At(0);
    if (mode.Equals(Base::TextView{"echo", 4})) {
        return RunEcho();
    }
    if (mode.Equals(Base::TextView{"exit", 4})) {
        if (arguments.Count() < 2) {
            return 1;
        }
        int64_t code = 0;
        if (!arguments.At(1).ParseInt64(code)) {
            return 1;
        }
        return static_cast<int>(code);
    }
    if (mode.Equals(Base::TextView{"error", 5})) {
        (void)WriteLineToStream(Platform::StandardError(), Base::TextView{"helper error", 12});
        return 3;
    }
    if (mode.Equals(Base::TextView{"sleep", 5})) {
        return RunSleep();
    }
    if (mode.Equals(Base::TextView{"arguments", 9})) {
        Platform::Stream output = Platform::StandardOutput();
        for (size_t index = 1; index < arguments.Count(); ++index) {
            if (!WriteLineToStream(output, arguments.At(index))) {
                return 1;
            }
        }
        return 0;
    }
    if (mode.Equals(Base::TextView{"child", 5})) {
        Base::TextView selfPath = arguments.Count() >= 2 ? arguments.At(1) : Base::TextView::FromCString(argumentValues[0]);
        return RunChild(arena, selfPath);
    }
    return 1;
}
