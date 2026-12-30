// 软件包数据库读取的单元测试：opkg 与 apk 两种假数据库、过滤、上限、文件列表与归属。
// SPDX-License-Identifier: GPL-3.0-only

#include "Support/TestFramework.h"

#include "Base/Arena.h"
#include "Base/Array.h"
#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/PackageManager.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

using Base::Arena;
using Base::Array;
using Base::Status;
using Base::StatusCode;
using Base::TextView;
using Platform::DetectPackageSource;
using Platform::FindFileOwner;
using Platform::FindPackage;
using Platform::ListPackageFiles;
using Platform::ListPackages;
using Platform::PackageFormat;
using Platform::PackageInfo;
using Platform::PackageSource;

namespace {
// 测试用内存池的块大小与总量上限
const size_t ARENA_CHUNK_BYTES = 4096;
const size_t ARENA_MAX_BYTES = 4194304;

// 测试用临时目录树：在 /tmp 下创建 info 与 db 两个目录，析构时删除其中的文件
class TempPackageTree {
public:
    TempPackageTree() { treePath[0] = '\0'; }

    ~TempPackageTree()
    {
        Remove();
    }

    // 创建目录树，失败返回 false
    bool Create()
    {
        char rootBuffer[256];
        memset(rootBuffer, 0, sizeof(rootBuffer));
        const int rootWritten = snprintf(rootBuffer, sizeof(rootBuffer), "/tmp/openwrt-mcp-pkg-XXXXXX");
        if (rootWritten < 0 || static_cast<size_t>(rootWritten) >= sizeof(rootBuffer)
            || mkdtemp(rootBuffer) == nullptr) {
            return false;
        }
        memset(treePath, 0, sizeof(treePath));
        const int pathWritten = snprintf(treePath, sizeof(treePath), "%s", rootBuffer);
        if (pathWritten < 0 || static_cast<size_t>(pathWritten) >= sizeof(treePath)) {
            treePath[0] = '\0';
            return false;
        }
        if (mkdir(InfoPath(), 0700) != 0) {
            return false;
        }
        if (mkdir(DbPath(), 0700) != 0) {
            return false;
        }
        return true;
    }

    // 软件包信息目录的路径
    const char* InfoPath()
    {
        const int written = snprintf(infoPath, sizeof(infoPath), "%s/info", treePath);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(infoPath)) {
            infoPath[0] = '\0';
        }
        return infoPath;
    }

    // 数据库所在目录的路径
    const char* DbPath()
    {
        const int written = snprintf(dbPath, sizeof(dbPath), "%s/db", treePath);
        if (written < 0 || static_cast<size_t>(written) >= sizeof(dbPath)) {
            dbPath[0] = '\0';
        }
        return dbPath;
    }

    // 拼出目录下的文件路径；放不下时得到空字符串
    static void JoinPath(char* output, size_t outputBytes, const char* directory, const char* fileName)
    {
        const int written = snprintf(output, outputBytes, "%s/%s", directory, fileName);
        if (written < 0 || static_cast<size_t>(written) >= outputBytes) {
            output[0] = '\0';
        }
    }

    // 写入文件，失败返回 false
    static bool WriteText(const char* filePath, const char* content)
    {
        FILE* file = fopen(filePath, "wb");
        if (file == nullptr) {
            return false;
        }
        const size_t length = strlen(content);
        const size_t written = fwrite(content, 1, length, file);
        const int closeResult = fclose(file);
        return written == length && closeResult == 0;
    }

    // 删除临时目录里的测试文件与目录
    void Remove()
    {
        if (treePath[0] == '\0') {
            return;
        }
        const char* infoNames[] = { "busybox.list", "busybox.control", "luci-app-test.list", "luci-app-test.control" };
        for (size_t index = 0; index < 4; ++index) {
            char filePath[512];
            JoinPath(filePath, sizeof(filePath), InfoPath(), infoNames[index]);
            unlink(filePath);
        }
        const char* dbNames[] = { "status", "installed" };
        for (size_t index = 0; index < 2; ++index) {
            char filePath[512];
            JoinPath(filePath, sizeof(filePath), DbPath(), dbNames[index]);
            unlink(filePath);
        }
        rmdir(InfoPath());
        rmdir(DbPath());
        rmdir(treePath);
        treePath[0] = '\0';
    }

private:
    char treePath[256];
    char infoPath[512];
    char dbPath[512];
};

// opkg 假数据库：三个包，两个已安装；真实的 status 文件没有 Description 和 Installed-Size，它们在 control 文件里
const char* const OPKG_STATUS =
    "Package: busybox\n"
    "Version: 1.37.0-r5\n"
    "Depends: libc\n"
    "Status: install user installed\n"
    "Architecture: aarch64_cortex-a53\n"
    "\n"
    "Package: luci-app-test\n"
    "Version: 1.0-1\n"
    "Depends: libc, luci-base\n"
    "Status: install user installed\n"
    "Architecture: all\n"
    "\n"
    "Package: old-package\n"
    "Version: 0.9-1\n"
    "Status: deinstall ok config-files\n"
    "Architecture: all\n"
    "\n";

// apk 假数据库：三个包，每条记录以 C: 开头、P: 在第二行，最后一条记录后没有空行
const char* const APK_INSTALLED =
    "C:Q1abc\n"
    "P:busybox\n"
    "V:1.37.0-r5\n"
    "A:aarch64_cortex-a53\n"
    "S:12345\n"
    "I:23456\n"
    "T:Busy Box utilities\n"
    "D:so:libc.musl-aarch64.so.1\n"
    "F:bin\n"
    "M:755\n"
    "R:busybox\n"
    "R:sh\n"
    "a:0:0:0:0\n"
    "Z:Q1def\n"
    "\n"
    "C:Q3abc\n"
    "P:libc-utils\n"
    "V:1.2.5-r0\n"
    "A:aarch64_cortex-a53\n"
    "S:10\n"
    "I:20\n"
    "T:Libc utilities\n"
    "D:musl\n"
    "F:usr/bin\n"
    "M:755\n"
    "R:ldd\n"
    "F:usr/lib\n"
    "R:libfoo.so\n"
    "R:libbar.so\n"
    "\n"
    "C:Q2abc\n"
    "P:luci-app-test\n"
    "V:1.0-1\n"
    "A:all\n"
    "S:100\n"
    "I:200\n"
    "T:Luci app test\n"
    "D:luci-base\n"
    "F:\n"
    "R:rootfile\n"
    "R:etc/second\n"
    "F:usr/share/luci\n"
    "R:main.js\n"
    "R:utils.js\n";

// emptySource 返回格式为 NONE 的数据库位置
PackageSource EmptySource()
{
    PackageSource source;
    source.format = PackageFormat::NONE;
    source.databasePath = "";
    source.infoDirectory = "";
    return source;
}

// 测试 opkg 数据库
void CheckOpkgSource(TempPackageTree& tree)
{
    char statusFile[512];
    TempPackageTree::JoinPath(statusFile, sizeof(statusFile), tree.DbPath(), "status");
    CHECK(TempPackageTree::WriteText(statusFile, OPKG_STATUS));

    char listFile[512];
    TempPackageTree::JoinPath(listFile, sizeof(listFile), tree.InfoPath(), "busybox.list");
    const char listContent[] = { '/', 'b', 'i', 'n', '/', 'b', 'u', 's', 'y', 'b', 'o', 'x', '\t', '/', 'b', 'i', 'n',
        '/', 'b', 'u', 's', 'y', 'b', 'o', 'x', '\n', '\n', '/', 'b', 'i', 'n', '/', 'b', 'u', 's', 'y', 'b', 'o', 'x',
        '.', 'e', 'x', 't', 'r', 'a', '\n', '\0' };
    CHECK(TempPackageTree::WriteText(listFile, listContent));
    char controlFile[512];
    TempPackageTree::JoinPath(controlFile, sizeof(controlFile), tree.InfoPath(), "busybox.control");
    CHECK(TempPackageTree::WriteText(controlFile,
        "Package: busybox\nInstalled-Size: 23456\nArchitecture: aarch64_cortex-a53\nDescription: Busy Box utilities\n"));

    char secondList[512];
    TempPackageTree::JoinPath(secondList, sizeof(secondList), tree.InfoPath(), "luci-app-test.list");
    CHECK(TempPackageTree::WriteText(secondList, "/usr/share/luci/main.js\n"));

    PackageSource source;
    source.format = PackageFormat::OPKG;
    source.databasePath = statusFile;
    source.infoDirectory = tree.InfoPath();

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    // 全部列出
    Array<PackageInfo> packages(arena);
    size_t totalCount = 0;
    Status listStatus = ListPackages(arena, source, TextView::FromCString(""), 10, packages, totalCount);
    CHECK(listStatus.IsOk());
    CHECK_UINT(2, packages.Count());
    CHECK_UINT(2, totalCount);
    CHECK(packages.At(0).name.Equals(TextView::FromCString("busybox")));
    CHECK(packages.At(0).version.Equals(TextView::FromCString("1.37.0-r5")));
    CHECK(packages.At(0).dependencies.Equals(TextView::FromCString("libc")));
    CHECK(packages.At(0).architecture.Equals(TextView::FromCString("aarch64_cortex-a53")));
    // status 里没有 Description 与 Installed-Size，列表里安装大小未知、说明为空
    CHECK_INT(-1, packages.At(0).installedBytes);
    CHECK_UINT(0, packages.At(0).description.length);
    CHECK(packages.At(1).name.Equals(TextView::FromCString("luci-app-test")));
    CHECK_INT(-1, packages.At(1).installedBytes);

    // 忽略大小写的过滤
    Array<PackageInfo> filtered(arena);
    size_t filteredTotal = 0;
    CHECK(ListPackages(arena, source, TextView::FromCString("LUCI"), 10, filtered, filteredTotal).IsOk());
    CHECK_UINT(1, filtered.Count());
    CHECK_UINT(1, filteredTotal);
    CHECK(filtered.At(0).name.Equals(TextView::FromCString("luci-app-test")));

    // 上限为 1 时只放入 1 个，但总数仍为 2
    Array<PackageInfo> limited(arena);
    size_t limitedTotal = 0;
    CHECK(ListPackages(arena, source, TextView::FromCString(""), 1, limited, limitedTotal).IsOk());
    CHECK_UINT(1, limited.Count());
    CHECK_UINT(2, limitedTotal);
    CHECK(limited.At(0).name.Equals(TextView::FromCString("busybox")));

    // 按完整名字查找
    bool found = false;
    PackageInfo package;
    CHECK(FindPackage(arena, source, TextView::FromCString("busybox"), found, package).IsOk());
    CHECK(found);
    CHECK(package.name.Equals(TextView::FromCString("busybox")));
    CHECK(package.version.Equals(TextView::FromCString("1.37.0-r5")));
    CHECK(package.architecture.Equals(TextView::FromCString("aarch64_cortex-a53")));
    CHECK(package.dependencies.Equals(TextView::FromCString("libc")));
    CHECK_INT(23456, package.installedBytes);
    // 说明取自 control 文件的 Description 字段，而不是第一行 Package
    CHECK(package.description.Equals(TextView::FromCString("Busy Box utilities")));

    bool missingFound = true;
    PackageInfo missingPackage;
    CHECK(FindPackage(arena, source, TextView::FromCString("old-package"), missingFound, missingPackage).IsOk());
    CHECK(!missingFound);
    bool unknownFound = true;
    CHECK(FindPackage(arena, source, TextView::FromCString("nope"), unknownFound, missingPackage).IsOk());
    CHECK(!unknownFound);

    // 不合法的名字
    bool badFound = false;
    Status badStatus = FindPackage(arena, source, TextView::FromCString("../x"), badFound, missingPackage);
    CHECK(badStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("invalid package name", badStatus.message);
    CHECK(!badFound);

    // 文件列表
    Array<TextView> files(arena);
    size_t fileTotal = 0;
    CHECK(ListPackageFiles(arena, source, TextView::FromCString("busybox"), 10, files, fileTotal).IsOk());
    CHECK_UINT(2, files.Count());
    CHECK_UINT(2, fileTotal);
    CHECK(files.At(0).Equals(TextView::FromCString("/bin/busybox")));
    CHECK(files.At(1).Equals(TextView::FromCString("/bin/busybox.extra")));

    Array<TextView> notInstalledFiles(arena);
    size_t notInstalledTotal = 0;
    Status notInstalledStatus = ListPackageFiles(arena, source, TextView::FromCString("old-package"), 10,
        notInstalledFiles, notInstalledTotal);
    CHECK(notInstalledStatus.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("package is not installed", notInstalledStatus.message);

    // 文件归属
    bool ownerFound = false;
    TextView ownerName;
    CHECK(FindFileOwner(arena, source, TextView::FromCString("/bin/busybox"), ownerFound, ownerName).IsOk());
    CHECK(ownerFound);
    CHECK(ownerName.Equals(TextView::FromCString("busybox")));

    bool secondOwnerFound = false;
    TextView secondOwnerName;
    CHECK(FindFileOwner(arena, source, TextView::FromCString("/usr/share/luci/main.js"), secondOwnerFound,
        secondOwnerName).IsOk());
    CHECK(secondOwnerFound);
    CHECK(secondOwnerName.Equals(TextView::FromCString("luci-app-test")));

    bool noOwnerFound = true;
    TextView noOwnerName;
    CHECK(FindFileOwner(arena, source, TextView::FromCString("/etc/passwd"), noOwnerFound, noOwnerName).IsOk());
    CHECK(!noOwnerFound);

    Status relativeStatus = FindFileOwner(arena, source, TextView::FromCString("bin/busybox"), noOwnerFound,
        noOwnerName);
    CHECK(relativeStatus.code == StatusCode::INVALID_ARGUMENT);
    CHECK_TEXT("path must be absolute", relativeStatus.message);
}

// 测试 apk 数据库
void CheckApkSource(TempPackageTree& tree)
{
    char installedFile[512];
    TempPackageTree::JoinPath(installedFile, sizeof(installedFile), tree.DbPath(), "installed");
    CHECK(TempPackageTree::WriteText(installedFile, APK_INSTALLED));

    PackageSource source;
    source.format = PackageFormat::APK;
    source.databasePath = installedFile;
    source.infoDirectory = "";

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);

    Array<PackageInfo> packages(arena);
    size_t totalCount = 0;
    CHECK(ListPackages(arena, source, TextView::FromCString(""), 10, packages, totalCount).IsOk());
    CHECK_UINT(3, packages.Count());
    CHECK_UINT(3, totalCount);
    CHECK(packages.At(0).name.Equals(TextView::FromCString("busybox")));
    CHECK(packages.At(0).version.Equals(TextView::FromCString("1.37.0-r5")));
    CHECK(packages.At(0).architecture.Equals(TextView::FromCString("aarch64_cortex-a53")));
    CHECK(packages.At(0).description.Equals(TextView::FromCString("Busy Box utilities")));
    CHECK(packages.At(0).dependencies.Equals(TextView::FromCString("so:libc.musl-aarch64.so.1")));
    CHECK_INT(23456, packages.At(0).installedBytes);
    CHECK(packages.At(1).name.Equals(TextView::FromCString("libc-utils")));
    CHECK(packages.At(1).version.Equals(TextView::FromCString("1.2.5-r0")));
    CHECK(packages.At(1).description.Equals(TextView::FromCString("Libc utilities")));
    CHECK_INT(20, packages.At(1).installedBytes);
    CHECK(packages.At(2).name.Equals(TextView::FromCString("luci-app-test")));
    CHECK_INT(200, packages.At(2).installedBytes);

    // 最后一条记录没有空行也能找到
    bool found = false;
    PackageInfo package;
    CHECK(FindPackage(arena, source, TextView::FromCString("luci-app-test"), found, package).IsOk());
    CHECK(found);
    CHECK(package.version.Equals(TextView::FromCString("1.0-1")));
    CHECK(package.description.Equals(TextView::FromCString("Luci app test")));
    CHECK(package.dependencies.Equals(TextView::FromCString("luci-base")));
    CHECK_INT(200, package.installedBytes);

    // 第一条与中间的包也要能找到
    bool middleFound = false;
    PackageInfo middlePackage;
    CHECK(FindPackage(arena, source, TextView::FromCString("libc-utils"), middleFound, middlePackage).IsOk());
    CHECK(middleFound);
    CHECK(middlePackage.version.Equals(TextView::FromCString("1.2.5-r0")));
    CHECK(middlePackage.description.Equals(TextView::FromCString("Libc utilities")));
    CHECK(middlePackage.dependencies.Equals(TextView::FromCString("musl")));
    CHECK_INT(20, middlePackage.installedBytes);

    // 文件的完整路径：根目录与两个长度不同的目录，每个目录下有多个文件
    Array<TextView> files(arena);
    size_t fileTotal = 0;
    CHECK(ListPackageFiles(arena, source, TextView::FromCString("luci-app-test"), 10, files, fileTotal).IsOk());
    CHECK_UINT(4, files.Count());
    CHECK(files.At(0).Equals(TextView::FromCString("/rootfile")));
    CHECK(files.At(1).Equals(TextView::FromCString("/etc/second")));
    CHECK(files.At(2).Equals(TextView::FromCString("/usr/share/luci/main.js")));
    CHECK(files.At(3).Equals(TextView::FromCString("/usr/share/luci/utils.js")));

    // 第一个包：不存在空行之后的包也能读到
    Array<TextView> busyboxFiles(arena);
    size_t busyboxTotal = 0;
    CHECK(ListPackageFiles(arena, source, TextView::FromCString("busybox"), 10, busyboxFiles, busyboxTotal).IsOk());
    CHECK_UINT(2, busyboxFiles.Count());
    CHECK_UINT(2, busyboxTotal);
    CHECK(busyboxFiles.At(0).Equals(TextView::FromCString("/bin/busybox")));
    CHECK(busyboxFiles.At(1).Equals(TextView::FromCString("/bin/sh")));

    // 中间的包：空行把前面的包与后面的包隔开
    Array<TextView> middleFiles(arena);
    size_t middleTotal = 0;
    CHECK(ListPackageFiles(arena, source, TextView::FromCString("libc-utils"), 10, middleFiles, middleTotal).IsOk());
    CHECK_UINT(3, middleFiles.Count());
    CHECK_UINT(3, middleTotal);
    CHECK(middleFiles.At(0).Equals(TextView::FromCString("/usr/bin/ldd")));
    CHECK(middleFiles.At(1).Equals(TextView::FromCString("/usr/lib/libfoo.so")));
    CHECK(middleFiles.At(2).Equals(TextView::FromCString("/usr/lib/libbar.so")));

    // 没有安装的包返回 NOT_FOUND
    Array<TextView> missingFiles(arena);
    size_t missingTotal = 0;
    Status missingStatus = ListPackageFiles(arena, source, TextView::FromCString("not-installed"), 10,
        missingFiles, missingTotal);
    CHECK(missingStatus.code == StatusCode::NOT_FOUND);
    CHECK_TEXT("package is not installed", missingStatus.message);

    // 文件归属：逐个文件核对
    const char* const ownedPaths[] = {
        "/bin/busybox", "/bin/sh", "/usr/bin/ldd", "/usr/lib/libfoo.so", "/usr/lib/libbar.so", "/rootfile",
        "/etc/second", "/usr/share/luci/main.js", "/usr/share/luci/utils.js",
    };
    const char* const ownedPackages[] = {
        "busybox", "busybox", "libc-utils", "libc-utils", "libc-utils", "luci-app-test", "luci-app-test",
        "luci-app-test", "luci-app-test",
    };
    for (size_t index = 0; index < 9; ++index) {
        bool ownerFound = false;
        TextView ownerName;
        CHECK(FindFileOwner(arena, source, TextView::FromCString(ownedPaths[index]), ownerFound, ownerName).IsOk());
        CHECK(ownerFound);
        CHECK(ownerName.Equals(TextView::FromCString(ownedPackages[index])));
    }

    bool noOwnerFound = true;
    TextView noOwnerName;
    CHECK(FindFileOwner(arena, source, TextView::FromCString("/bin/other"), noOwnerFound, noOwnerName).IsOk());
    CHECK(!noOwnerFound);
    CHECK(FindFileOwner(arena, source, TextView::FromCString("/usr/share/luci"), noOwnerFound, noOwnerName).IsOk());
    CHECK(!noOwnerFound);
}

// 构造长说明的 apk 记录
void CheckLongDescription(TempPackageTree& tree)
{
    const size_t descriptionLength = 9000;
    char* content = static_cast<char*>(malloc(descriptionLength + 128));
    CHECK(content != nullptr);
    if (content == nullptr) {
        return;
    }
    size_t offset = 0;
    const char* head = "C:Q9\nP:longpkg\nV:1.0\nT:";
    memcpy(content + offset, head, strlen(head));
    offset += strlen(head);
    memset(content + offset, 'x', descriptionLength);
    offset += descriptionLength;
    content[offset] = '\n';
    ++offset;
    content[offset] = '\0';

    char installedFile[512];
    TempPackageTree::JoinPath(installedFile, sizeof(installedFile), tree.DbPath(), "installed");
    CHECK(TempPackageTree::WriteText(installedFile, content));
    free(content);

    PackageSource source;
    source.format = PackageFormat::APK;
    source.databasePath = installedFile;
    source.infoDirectory = "";

    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    bool found = false;
    PackageInfo package;
    CHECK(FindPackage(arena, source, TextView::FromCString("longpkg"), found, package).IsOk());
    CHECK(found);
    // LineReader 每行最多保留 8192 字节，去掉开头的 "T:" 后说明长 8190
    CHECK_UINT(8190, package.description.length);
    CHECK(package.version.Equals(TextView::FromCString("1.0")));
}

// 格式为 NONE 时所有函数返回 UNAVAILABLE
void CheckNoDatabase()
{
    PackageSource source = EmptySource();
    Arena arena(ARENA_CHUNK_BYTES, ARENA_MAX_BYTES);
    Array<PackageInfo> packages(arena);
    size_t totalCount = 0;
    CHECK(ListPackages(arena, source, TextView::FromCString(""), 10, packages, totalCount).code
        == StatusCode::UNAVAILABLE);
    bool found = false;
    PackageInfo package;
    CHECK(FindPackage(arena, source, TextView::FromCString("busybox"), found, package).code
        == StatusCode::UNAVAILABLE);
    Array<TextView> files(arena);
    size_t fileTotal = 0;
    CHECK(ListPackageFiles(arena, source, TextView::FromCString("busybox"), 10, files, fileTotal).code
        == StatusCode::UNAVAILABLE);
    TextView ownerName;
    CHECK(FindFileOwner(arena, source, TextView::FromCString("/bin/busybox"), found, ownerName).code
        == StatusCode::UNAVAILABLE);
    PackageSource detected = DetectPackageSource();
    CHECK(detected.databasePath != nullptr);
    CHECK(detected.infoDirectory != nullptr);
}
}

TEST_CASE(PackageManagerOpkg)
{
    TempPackageTree tree;
    CHECK(tree.Create());
    CheckOpkgSource(tree);
    tree.Remove();
}

TEST_CASE(PackageManagerApk)
{
    TempPackageTree tree;
    CHECK(tree.Create());
    CheckApkSource(tree);
    tree.Remove();
}

TEST_CASE(PackageManagerLongDescription)
{
    TempPackageTree tree;
    CHECK(tree.Create());
    CheckLongDescription(tree);
    tree.Remove();
}

TEST_CASE(PackageManagerNoDatabase)
{
    CheckNoDatabase();
}
