// 测试临时目录与环境变量辅助实现：按平台提供唯一目录创建、递归删除与环境变量设置。
// SPDX-License-Identifier: GPL-3.0-only
#include "Support/TestDirectory.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace Support {

namespace {

#ifdef _WIN32
// 递归删除 Windows 目录树
void RemoveDirectoryTreeWin(const char* dirPath)
{
    char pattern[MAX_PATH];
    int patternLen = _snprintf(pattern, sizeof(pattern), "%s\\*", dirPath);
    if (patternLen <= 0 || static_cast<size_t>(patternLen) >= sizeof(pattern)) {
        return;
    }
    WIN32_FIND_DATAA findData{};
    HANDLE findHandle = FindFirstFileA(pattern, &findData);
    if (findHandle != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(findData.cFileName, ".") == 0 || strcmp(findData.cFileName, "..") == 0) {
                continue;
            }
            char childPath[MAX_PATH];
            int childLen = _snprintf(childPath, sizeof(childPath), "%s\\%s", dirPath, findData.cFileName);
            if (childLen > 0 && static_cast<size_t>(childLen) < sizeof(childPath)) {
                if ((findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    RemoveDirectoryTreeWin(childPath);
                } else {
                    (void)DeleteFileA(childPath);
                }
            }
        } while (FindNextFileA(findHandle, &findData) != FALSE);
        FindClose(findHandle);
    }
    (void)RemoveDirectoryA(dirPath);
}
#else
// 递归删除 POSIX 目录树
void RemoveDirectoryTreePosix(const char* dirPath)
{
    DIR* dir = opendir(dirPath);
    if (dir != nullptr) {
        struct dirent* entry = nullptr;
        while ((entry = readdir(dir)) != nullptr) {
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
                continue;
            }
            char childPath[4096];
            int childLen = snprintf(childPath, sizeof(childPath), "%s/%s", dirPath, entry->d_name);
            if (childLen > 0 && static_cast<size_t>(childLen) < sizeof(childPath)) {
                struct stat st{};
                if (lstat(childPath, &st) == 0 && S_ISDIR(st.st_mode)) {
                    RemoveDirectoryTreePosix(childPath);
                } else {
                    (void)unlink(childPath);
                }
            }
        }
        closedir(dir);
    }
    (void)rmdir(dirPath);
}
#endif

}

bool CreateTestDirectory(char* path, size_t capacity)
{
    if (path == nullptr || capacity == 0) {
        return false;
    }
#ifdef _WIN32
    static LONG nextId = 0;
    LONG uniqueId = InterlockedIncrement(&nextId);
    char tempBase[MAX_PATH];
    DWORD tempLen = GetTempPathA(MAX_PATH, tempBase);
    if (tempLen == 0 || tempLen >= MAX_PATH) {
        return false;
    }
    int written = _snprintf(
        path,
        capacity,
        "%sopenwrt_mcp_test_%lu_%ld",
        tempBase,
        static_cast<unsigned long>(GetCurrentProcessId()),
        uniqueId);
    if (written <= 0 || static_cast<size_t>(written) >= capacity) {
        return false;
    }
    if (!CreateDirectoryA(path, nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
    }
    return true;
#else
    static unsigned long nextId = 0;
    unsigned long uniqueId = ++nextId;
    const char* tempBase = getenv("TMPDIR");
    if (tempBase == nullptr || tempBase[0] == '\0') {
        tempBase = "/tmp";
    }
    int written = snprintf(
        path,
        capacity,
        "%s/openwrt_mcp_test_%lu_%lu",
        tempBase,
        static_cast<unsigned long>(getpid()),
        uniqueId);
    if (written <= 0 || static_cast<size_t>(written) >= capacity) {
        return false;
    }
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        return false;
    }
    return true;
#endif
}

void RemoveTestDirectory(const char* path)
{
    if (path == nullptr || path[0] == '\0') {
        return;
    }
#ifdef _WIN32
    RemoveDirectoryTreeWin(path);
#else
    RemoveDirectoryTreePosix(path);
#endif
}

void SetTestEnvironment(const char* name, const char* value)
{
    if (name == nullptr) {
        return;
    }
#ifdef _WIN32
    (void)SetEnvironmentVariableA(name, value);
#else
    if (value == nullptr) {
        (void)unsetenv(name);
    } else {
        (void)setenv(name, value, 1);
    }
#endif
}

}
