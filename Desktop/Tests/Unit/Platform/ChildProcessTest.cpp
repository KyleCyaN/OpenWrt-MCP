// 平台子进程单元测试：验证管道通信、退出码、参数传递、进程组终止与句柄回收。
// SPDX-License-Identifier: GPL-3.0-only
#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/TextView.h"
#include "Platform/ChildProcess.h"
#include "Platform/LineReader.h"
#include "Platform/Thread.h"
#include "Support/TestFramework.h"

#include <string.h>

namespace {

// 管道读取线程上下文
struct ReadPipeContext {
    Platform::Stream stream;
    Platform::Event finishedEvent;
    Platform::ReadResult lastResult;

    // 构造读取上下文
    ReadPipeContext(Platform::Stream targetStream)
        : stream(targetStream), finishedEvent(true), lastResult(Platform::ReadResult::END)
    {
    }
};

// 在后台线程中阻塞读取管道直到结束
void ReadUntilEnd(void* parameter)
{
    ReadPipeContext* context = static_cast<ReadPipeContext*>(parameter);
    Platform::LineReader reader(context->stream, 4096);
    Base::TextView line;
    for (;;) {
        Platform::ReadResult result = reader.ReadLine(line);
        if (result != Platform::ReadResult::LINE) {
            context->lastResult = result;
            break;
        }
    }
    context->finishedEvent.Set();
}

// 在工作线程中启动子进程的上下文
struct StartInThreadContext {
    Platform::ChildProcess* process;
    const Base::Array<Base::TextView>* arguments;
    Base::Status status;
};

// 在工作线程中启动子进程
void StartChildInThread(void* parameter)
{
    StartInThreadContext* context = static_cast<StartInThreadContext*>(parameter);
    context->status = context->process->Start(*context->arguments);
}

}

// 回显三行，其中一行 200000 字节
TEST_CASE(PlatformChildProcessEchoLargeLine)
{
    Base::Arena arena(4096, 512 * 1024);
    Base::Array<Base::TextView> args(arena);
    CHECK(args.Push(Base::TextView::FromCString(PLATFORM_HELPER_PATH)).IsOk());
    CHECK(args.Push(Base::TextView{"echo", 4}).IsOk());

    Platform::ChildProcess process;
    CHECK(process.Start(args).IsOk());

    const size_t largeLength = 200000;
    char* largeBuffer = static_cast<char*>(arena.Allocate(largeLength, 1));
    CHECK(largeBuffer != nullptr);
    if (largeBuffer == nullptr) {
        return;
    }
    memset(largeBuffer, 'A', largeLength);
    Base::TextView largeLine{largeBuffer, largeLength};

    CHECK(process.WriteLine(Base::TextView{"first", 5}).IsOk());
    CHECK(process.WriteLine(largeLine).IsOk());
    CHECK(process.WriteLine(Base::TextView{"third", 5}).IsOk());

    Platform::LineReader reader(process.OutputStream(), 300000);
    Base::TextView line;
    CHECK(reader.ReadLine(line) == Platform::ReadResult::LINE);
    CHECK(line.Equals(Base::TextView{"first", 5}));
    CHECK(reader.ReadLine(line) == Platform::ReadResult::LINE);
    CHECK(line.Equals(largeLine));
    CHECK(reader.ReadLine(line) == Platform::ReadResult::LINE);
    CHECK(line.Equals(Base::TextView{"third", 5}));

    process.Close();
}

// 退出码 0、7、127；WaitForExit 调两次结果相同
TEST_CASE(PlatformChildProcessExitCodesAndRepeatWait)
{
    const int expectedCodes[3] = {0, 7, 127};
    const char* codeTexts[3] = {"0", "7", "127"};

    for (int index = 0; index < 3; ++index) {
        Base::Arena arena(4096, 65536);
        Base::Array<Base::TextView> args(arena);
        CHECK(args.Push(Base::TextView::FromCString(PLATFORM_HELPER_PATH)).IsOk());
        CHECK(args.Push(Base::TextView{"exit", 4}).IsOk());
        CHECK(args.Push(Base::TextView::FromCString(codeTexts[index])).IsOk());

        Platform::ChildProcess process;
        CHECK(process.Start(args).IsOk());

        int firstExitCode = -1;
        int secondExitCode = -1;
        CHECK(process.WaitForExit(5000, firstExitCode));
        CHECK_INT(expectedCodes[index], firstExitCode);
        CHECK(process.WaitForExit(5000, secondExitCode));
        CHECK_INT(expectedCodes[index], secondExitCode);
        process.Close();
    }
}

// 标准错误能读到
TEST_CASE(PlatformChildProcessErrorStream)
{
    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> args(arena);
    CHECK(args.Push(Base::TextView::FromCString(PLATFORM_HELPER_PATH)).IsOk());
    CHECK(args.Push(Base::TextView{"error", 5}).IsOk());

    Platform::ChildProcess process;
    CHECK(process.Start(args).IsOk());

    Platform::LineReader errorReader(process.ErrorStream(), 1024);
    Base::TextView line;
    CHECK(errorReader.ReadLine(line) == Platform::ReadResult::LINE);
    CHECK(line.Equals(Base::TextView{"helper error", 12}));
    CHECK(errorReader.ReadLine(line) == Platform::ReadResult::END);

    int exitCode = 0;
    CHECK(process.WaitForExit(5000, exitCode));
    CHECK_INT(3, exitCode);
    process.Close();
}

// 参数原样传递（空字符串、空格、双引号、反斜杠结尾、$HOME、;、中文）
TEST_CASE(PlatformChildProcessArgumentsPreserved)
{
    const char* samples[] = {
        "",
        "hello world",
        "say \"hi\"",
        "trailing\\",
        "$HOME",
        "a;b",
        "\xE4\xB8\xAD\xE6\x96\x87"
    };
    const size_t sampleCount = sizeof(samples) / sizeof(samples[0]);

    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> args(arena);
    CHECK(args.Push(Base::TextView::FromCString(PLATFORM_HELPER_PATH)).IsOk());
    CHECK(args.Push(Base::TextView{"arguments", 9}).IsOk());
    for (size_t index = 0; index < sampleCount; ++index) {
        CHECK(args.Push(Base::TextView::FromCString(samples[index])).IsOk());
    }

    Platform::ChildProcess process;
    CHECK(process.Start(args).IsOk());

    Platform::LineReader reader(process.OutputStream(), 1024);
    Base::TextView line;
    for (size_t index = 0; index < sampleCount; ++index) {
        CHECK(reader.ReadLine(line) == Platform::ReadResult::LINE);
        CHECK(line.Equals(Base::TextView::FromCString(samples[index])));
    }
    CHECK(reader.ReadLine(line) == Platform::ReadResult::END);
    process.Close();
}

// 读线程阻塞时 Terminate 能让它在 2 秒内结束
TEST_CASE(PlatformChildProcessTerminateUnblocksReader)
{
    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> args(arena);
    CHECK(args.Push(Base::TextView::FromCString(PLATFORM_HELPER_PATH)).IsOk());
    CHECK(args.Push(Base::TextView{"sleep", 5}).IsOk());

    Platform::ChildProcess process;
    CHECK(process.Start(args).IsOk());

    ReadPipeContext context(process.OutputStream());
    Platform::Thread readerThread;
    CHECK(readerThread.Start(ReadUntilEnd, &context).IsOk());

    process.Terminate();
    CHECK(context.finishedEvent.Wait(2000));
    CHECK(context.lastResult == Platform::ReadResult::END);
    CHECK(readerThread.Join(2000));
    process.Close();
}

// child 模式下 Terminate 后输出管道在 2 秒内读到 END（说明孙进程也结束了）
TEST_CASE(PlatformChildProcessTerminateKillsGrandchild)
{
    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> args(arena);
    CHECK(args.Push(Base::TextView::FromCString(PLATFORM_HELPER_PATH)).IsOk());
    CHECK(args.Push(Base::TextView{"child", 5}).IsOk());
    CHECK(args.Push(Base::TextView::FromCString(PLATFORM_HELPER_PATH)).IsOk());

    Platform::ChildProcess process;
    CHECK(process.Start(args).IsOk());

    Platform::LineReader reader(process.OutputStream(), 1024);
    Base::TextView line;
    CHECK(reader.ReadLine(line) == Platform::ReadResult::LINE);
    CHECK(line.Equals(Base::TextView{"ready", 5}));

    ReadPipeContext context(process.OutputStream());
    Platform::Thread readerThread;
    CHECK(readerThread.Start(ReadUntilEnd, &context).IsOk());

    process.Terminate();
    CHECK(context.finishedEvent.Wait(2000));
    CHECK(context.lastResult == Platform::ReadResult::END);
    CHECK(readerThread.Join(2000));
    process.Close();
}

// 不存在的程序返回 UNAVAILABLE；同一对象 Close 后能再次 Start
TEST_CASE(PlatformChildProcessMissingProgramAndRestart)
{
    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> missingArgs(arena);
#ifdef _WIN32
    CHECK(missingArgs.Push(Base::TextView{"C:\\no_such_dir_12345\\missing.exe", 31}).IsOk());
#else
    CHECK(missingArgs.Push(Base::TextView{"/no_such_dir_12345/missing", 26}).IsOk());
#endif

    Platform::ChildProcess process;
    Base::Status status = process.Start(missingArgs);
    CHECK(!status.IsOk());
    CHECK(status.code == Base::StatusCode::UNAVAILABLE);

    Base::Array<Base::TextView> validArgs(arena);
    CHECK(validArgs.Push(Base::TextView::FromCString(PLATFORM_HELPER_PATH)).IsOk());
    CHECK(validArgs.Push(Base::TextView{"exit", 4}).IsOk());
    CHECK(validArgs.Push(Base::TextView{"0", 1}).IsOk());

    CHECK(process.Start(validArgs).IsOk());
    int exitCode = -1;
    CHECK(process.WaitForExit(5000, exitCode));
    CHECK_INT(0, exitCode);
    process.Close();

    CHECK(process.Start(validArgs).IsOk());
    exitCode = -1;
    CHECK(process.WaitForExit(5000, exitCode));
    CHECK_INT(0, exitCode);
    process.Close();
}

// 子进程退出后 WriteLine 最终返回 UNAVAILABLE 而且测试程序没有被信号结束
TEST_CASE(PlatformChildProcessWriteAfterExit)
{
    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> args(arena);
    CHECK(args.Push(Base::TextView::FromCString(PLATFORM_HELPER_PATH)).IsOk());
    CHECK(args.Push(Base::TextView{"exit", 4}).IsOk());
    CHECK(args.Push(Base::TextView{"0", 1}).IsOk());

    Platform::ChildProcess process;
    CHECK(process.Start(args).IsOk());

    int exitCode = -1;
    CHECK(process.WaitForExit(5000, exitCode));
    CHECK_INT(0, exitCode);

    Base::Status writeStatus = Base::Status::Ok();
    for (int attempt = 0; attempt < 16; ++attempt) {
        writeStatus = process.WriteLine(Base::TextView{"ping", 4});
        if (!writeStatus.IsOk()) {
            break;
        }
    }
    CHECK(!writeStatus.IsOk());
    CHECK(writeStatus.code == Base::StatusCode::UNAVAILABLE);
    process.Close();
}

// 启动线程退出后子进程仍继续存活并可正常通信
TEST_CASE(PlatformChildProcessSurvivesStarterThread)
{
    Base::Arena arena(4096, 65536);
    Base::Array<Base::TextView> args(arena);
    CHECK(args.Push(Base::TextView::FromCString(PLATFORM_HELPER_PATH)).IsOk());
    CHECK(args.Push(Base::TextView{"echo", 4}).IsOk());

    Platform::ChildProcess process;
    StartInThreadContext context{&process, &args, Base::Status::Ok()};
    {
        Platform::Thread starterThread;
        CHECK(starterThread.Start(StartChildInThread, &context).IsOk());
        CHECK(starterThread.Join(Platform::WAIT_FOREVER));
    }
    CHECK(context.status.IsOk());

    int exitCode = -1;
    CHECK(!process.WaitForExit(300, exitCode));

    CHECK(process.WriteLine(Base::TextView{"ping", 4}).IsOk());
    Platform::LineReader reader(process.OutputStream(), 1024);
    Base::TextView line;
    CHECK(reader.ReadLine(line) == Platform::ReadResult::LINE);
    CHECK(line.Equals(Base::TextView{"ping", 4}));

    process.Close();
}
