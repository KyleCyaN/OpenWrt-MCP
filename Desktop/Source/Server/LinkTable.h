// 路由器连接表：按地址复用连接、管理引用计数、空闲回收与上限淘汰。
// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Base/Status.h"
#include "Base/TextView.h"
#include "Platform/Thread.h"
#include "Server/RouterLink.h"

#include <stddef.h>
#include <stdint.h>

namespace Server {

// 最大同时连接数
const size_t MAX_LINKS = 16;
// 默认空闲关闭时间（毫秒）
const uint64_t IDLE_CLOSE_MS = 600000;

// 按地址复用的连接表；对象的引用数大于 0 时不会被删除
class LinkTable {
public:
    LinkTable(LinkObserver& linkObserver, Base::TextView sshProgram, const char* version, uint64_t idleCloseMs);
    ~LinkTable();
    LinkTable(const LinkTable&) = delete;
    LinkTable& operator=(const LinkTable&) = delete;

    // 取得连接，没有或已经断开就新建；必须用 Release 归还。满了返回 UNAVAILABLE "too many routers are connected at the same time; try again shortly"
    [[nodiscard]] Base::Status Acquire(Base::TextView key, Base::TextView target, Base::TextView host, uint16_t port, RouterLink*& link);
    // 归还连接引用
    void Release(RouterLink* link);
    // 按编号取得，不新建，没有返回 nullptr；也要 Release
    RouterLink* AcquireById(uint64_t linkId);
    // 记录这条连接有没有未完成的调用
    void AddCall(uint64_t linkId);
    // 减少这条连接未完成的调用计数
    void RemoveCall(uint64_t linkId);
    // 没有未完成的调用、连接成功已超过 minimumAgeMs 时关闭它，返回是否关闭了
    bool CloseIfUnused(RouterLink* link, uint64_t minimumAgeMs);
    // 定时调用：检查握手期限，关闭空闲的连接，删除已经断开、没有引用的对象
    void Maintain(uint64_t nowMs);
    // 请求停止全部连接并拒绝新建连接
    void RequestStopAll();
    // 停止全部连接并等待
    void StopAll();

private:
    // 连接表槽位
    struct Entry {
        RouterLink* link;
        size_t refCount;
        size_t callCount;
        uint64_t lastUsedMs;
        bool closing;
    };

    // 在锁内按指针查找槽位索引，找不到返回 MAX_LINKS
    size_t FindIndexByPointerLocked(const RouterLink* link) const;
    // 在锁内按编号查找槽位索引，找不到返回 MAX_LINKS
    size_t FindIndexByIdLocked(uint64_t linkId) const;
    // 在锁内查找可复用的槽位索引，找不到返回 MAX_LINKS
    size_t FindReusableByKeyLocked(Base::TextView key) const;
    // 在锁内查找空槽位索引，找不到返回 MAX_LINKS
    size_t FindFreeSlotLocked() const;
    // 在锁外停止、等待并删除一批连接
    static void DestroyLinks(RouterLink** list, size_t count);

    LinkObserver& observer;
    Base::TextView sshProgramPath;
    const char* serverVersion;
    uint64_t idleTimeoutMs;
    Platform::Mutex tableLock;
    Entry entries[MAX_LINKS];
    uint64_t nextLinkId;
    bool stopping;
};

}
