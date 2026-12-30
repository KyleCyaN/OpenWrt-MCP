// 路由器连接表实现：线程安全地管理连接生命周期、引用计数与空闲淘汰。
// SPDX-License-Identifier: GPL-3.0-only
#include "Server/LinkTable.h"

#include "Base/Runtime.h"

#include <stdlib.h>

namespace Server {

namespace {

const uint32_t EVICT_WAIT_TIMEOUT_MS = 3000;

}

LinkTable::LinkTable(LinkObserver& linkObserver, Base::TextView sshProgram, const char* version, uint64_t idleCloseMs)
    : observer(linkObserver),
      sshProgramPath(sshProgram),
      serverVersion(version),
      idleTimeoutMs(idleCloseMs),
      entries{},
      nextLinkId(1),
      stopping(false)
{
}

LinkTable::~LinkTable()
{
    StopAll();
}

size_t LinkTable::FindIndexByPointerLocked(const RouterLink* link) const
{
    if (link == nullptr) {
        return MAX_LINKS;
    }
    for (size_t index = 0; index < MAX_LINKS; ++index) {
        if (entries[index].link == link) {
            return index;
        }
    }
    return MAX_LINKS;
}

size_t LinkTable::FindIndexByIdLocked(uint64_t linkId) const
{
    if (linkId == 0) {
        return MAX_LINKS;
    }
    for (size_t index = 0; index < MAX_LINKS; ++index) {
        if (entries[index].link != nullptr && entries[index].link->Id() == linkId) {
            return index;
        }
    }
    return MAX_LINKS;
}

size_t LinkTable::FindReusableByKeyLocked(Base::TextView key) const
{
    for (size_t index = 0; index < MAX_LINKS; ++index) {
        const Entry& entry = entries[index];
        if (entry.link == nullptr || entry.closing) {
            continue;
        }
        if (entry.link->State() == LinkState::CLOSED) {
            continue;
        }
        if (entry.link->Key().Equals(key)) {
            return index;
        }
    }
    return MAX_LINKS;
}

size_t LinkTable::FindFreeSlotLocked() const
{
    for (size_t index = 0; index < MAX_LINKS; ++index) {
        if (entries[index].link == nullptr) {
            return index;
        }
    }
    return MAX_LINKS;
}

void LinkTable::DestroyLinks(RouterLink** list, size_t count)
{
    for (size_t index = 0; index < count; ++index) {
        if (list[index] != nullptr) {
            list[index]->RequestStop();
        }
    }
    for (size_t index = 0; index < count; ++index) {
        if (list[index] != nullptr) {
            (void)list[index]->Join(Platform::WAIT_FOREVER);
            list[index]->~RouterLink();
            free(list[index]);
            list[index] = nullptr;
        }
    }
}

Base::Status LinkTable::Acquire(Base::TextView key, Base::TextView target, Base::TextView host, uint16_t port, RouterLink*& link)
{
    link = nullptr;
    uint64_t nowMs = Platform::NowMs();

    for (int attempt = 0; attempt < 2; ++attempt) {
        RouterLink* evictCandidate = nullptr;
        RouterLink* createdLink = nullptr;

        {
            Platform::MutexLock lock(tableLock);
            if (stopping) {
                return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "the program is stopping");
            }
            size_t reusableIndex = FindReusableByKeyLocked(key);
            if (reusableIndex < MAX_LINKS) {
                entries[reusableIndex].refCount += 1;
                entries[reusableIndex].lastUsedMs = nowMs;
                link = entries[reusableIndex].link;
                return Base::Status::Ok();
            }

            size_t freeIndex = FindFreeSlotLocked();
            if (freeIndex < MAX_LINKS) {
                uint64_t assignedId = nextLinkId;
                nextLinkId += 1;

                void* memory = malloc(sizeof(RouterLink));
                if (memory == nullptr) {
                    return Base::Status::Fail(Base::StatusCode::UNAVAILABLE, "out of memory");
                }
                LinkSettings settings{};
                settings.linkId = assignedId;
                settings.key = key;
                settings.target = target;
                settings.host = host;
                settings.port = port;
                settings.sshProgram = sshProgramPath;
                settings.version = serverVersion;

                createdLink = new (memory) RouterLink(settings, observer);
                Base::Status startStatus = createdLink->Start();
                if (!startStatus.IsOk()) {
                    createdLink->~RouterLink();
                    free(createdLink);
                    return startStatus;
                }
                entries[freeIndex].link = createdLink;
                entries[freeIndex].refCount = 1;
                entries[freeIndex].callCount = 0;
                entries[freeIndex].lastUsedMs = nowMs;
                entries[freeIndex].closing = false;
                link = createdLink;
                return Base::Status::Ok();
            } else if (attempt == 0) {
                size_t oldestIndex = MAX_LINKS;
                for (size_t index = 0; index < MAX_LINKS; ++index) {
                    const Entry& entry = entries[index];
                    if (entry.link != nullptr && entry.refCount == 0 && entry.callCount == 0) {
                        if (oldestIndex == MAX_LINKS || entry.lastUsedMs < entries[oldestIndex].lastUsedMs) {
                            oldestIndex = index;
                        }
                    }
                }
                if (oldestIndex < MAX_LINKS) {
                    entries[oldestIndex].closing = true;
                    evictCandidate = entries[oldestIndex].link;
                    entries[oldestIndex].refCount += 1;
                }
            }
        }

        if (evictCandidate == nullptr) {
            break;
        }

        evictCandidate->RequestStop();
        bool joined = evictCandidate->Join(EVICT_WAIT_TIMEOUT_MS);
        RouterLink* toDelete = nullptr;
        {
            Platform::MutexLock lock(tableLock);
            size_t slot = FindIndexByPointerLocked(evictCandidate);
            if (slot < MAX_LINKS) {
                if (entries[slot].refCount > 0) {
                    entries[slot].refCount -= 1;
                }
                if (joined && entries[slot].refCount == 0 && entries[slot].callCount == 0) {
                    toDelete = entries[slot].link;
                    entries[slot] = Entry{};
                }
            }
        }
        if (toDelete != nullptr) {
            toDelete->~RouterLink();
            free(toDelete);
        }
    }

    return Base::Status::Fail(
        Base::StatusCode::UNAVAILABLE,
        "too many routers are connected at the same time; try again shortly");
}

void LinkTable::Release(RouterLink* link)
{
    if (link == nullptr) {
        return;
    }
    uint64_t nowMs = Platform::NowMs();
    Platform::MutexLock lock(tableLock);
    size_t index = FindIndexByPointerLocked(link);
    if (index < MAX_LINKS) {
        if (entries[index].refCount > 0) {
            entries[index].refCount -= 1;
        }
        entries[index].lastUsedMs = nowMs;
    }
}

RouterLink* LinkTable::AcquireById(uint64_t linkId)
{
    Platform::MutexLock lock(tableLock);
    size_t index = FindIndexByIdLocked(linkId);
    if (index < MAX_LINKS) {
        entries[index].refCount += 1;
        return entries[index].link;
    }
    return nullptr;
}

void LinkTable::AddCall(uint64_t linkId)
{
    uint64_t nowMs = Platform::NowMs();
    Platform::MutexLock lock(tableLock);
    size_t index = FindIndexByIdLocked(linkId);
    if (index < MAX_LINKS) {
        entries[index].callCount += 1;
        entries[index].lastUsedMs = nowMs;
    }
}

void LinkTable::RemoveCall(uint64_t linkId)
{
    uint64_t nowMs = Platform::NowMs();
    Platform::MutexLock lock(tableLock);
    size_t index = FindIndexByIdLocked(linkId);
    if (index < MAX_LINKS) {
        if (entries[index].callCount > 0) {
            entries[index].callCount -= 1;
        }
        entries[index].lastUsedMs = nowMs;
    }
}

bool LinkTable::CloseIfUnused(RouterLink* link, uint64_t minimumAgeMs)
{
    if (link == nullptr) {
        return false;
    }
    uint64_t onlineSince = link->OnlineSinceMs();
    if (onlineSince == 0) {
        return false;
    }
    uint64_t nowMs = Platform::NowMs();
    if (nowMs < onlineSince || (nowMs - onlineSince) < minimumAgeMs) {
        return false;
    }

    bool shouldStop = false;
    {
        Platform::MutexLock lock(tableLock);
        size_t index = FindIndexByPointerLocked(link);
        if (index < MAX_LINKS && entries[index].callCount == 0 && !entries[index].closing) {
            entries[index].closing = true;
            shouldStop = true;
        }
    }
    if (shouldStop) {
        link->RequestStop();
    }
    return shouldStop;
}

void LinkTable::Maintain(uint64_t nowMs)
{
    RouterLink* toDelete[MAX_LINKS]{};
    size_t deleteCount = 0;

    {
        Platform::MutexLock lock(tableLock);
        for (size_t index = 0; index < MAX_LINKS; ++index) {
            Entry& entry = entries[index];
            if (entry.link == nullptr) {
                continue;
            }
            if (entry.link->State() == LinkState::CLOSED && entry.refCount == 0 && entry.callCount == 0) {
                toDelete[deleteCount] = entry.link;
                deleteCount += 1;
                entry = Entry{};
                continue;
            }
            if (entry.refCount == 0 && entry.callCount == 0 && !entry.closing &&
                nowMs >= entry.lastUsedMs && (nowMs - entry.lastUsedMs) > idleTimeoutMs) {
                entry.closing = true;
                entry.link->RequestStop();
                continue;
            }
            entry.link->CheckDeadline(nowMs);
        }
    }

    DestroyLinks(toDelete, deleteCount);
}

void LinkTable::RequestStopAll()
{
    Platform::MutexLock lock(tableLock);
    stopping = true;
    for (size_t index = 0; index < MAX_LINKS; ++index) {
        if (entries[index].link != nullptr) {
            entries[index].closing = true;
            entries[index].link->RequestStop();
        }
    }
}

void LinkTable::StopAll()
{
    RouterLink* toDestroy[MAX_LINKS]{};
    size_t destroyCount = 0;
    {
        Platform::MutexLock lock(tableLock);
        stopping = true;
        for (size_t index = 0; index < MAX_LINKS; ++index) {
            if (entries[index].link != nullptr) {
                toDestroy[destroyCount] = entries[index].link;
                destroyCount += 1;
                entries[index] = Entry{};
            }
        }
    }
    DestroyLinks(toDestroy, destroyCount);
}

}
