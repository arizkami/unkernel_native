// virtio-mmio (version 2) device model and a virtio-blk device on top of a
// Windows file handle. Requests are served synchronously inside the
// QUEUE_NOTIFY register write, the same way LKL's own tools/lkl/lib does it;
// the completion interrupt is raised with lkl_trigger_irq() before the
// write returns.
#include "virtio.hpp"

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>

#include "host.hpp"
#include "unet.hpp"

namespace virtio {
namespace {

// ---- iomem windows ---------------------------------------------------------
// A fake bus address is (region index << 24) | register offset; index 0 is
// never handed out so that NULL stays invalid.

constexpr int kIomemShift = 24;
constexpr int kIomemRegions = 256;

class Device;
Device* g_regions[kIomemRegions];

// ---- virtio-mmio registers and ring layout ---------------------------------

enum : std::uint32_t {
    kMagicValue = 0x000,
    kVersion = 0x004,
    kDeviceId = 0x008,
    kVendorId = 0x00c,
    kDeviceFeatures = 0x010,
    kDeviceFeaturesSel = 0x014,
    kDriverFeatures = 0x020,
    kDriverFeaturesSel = 0x024,
    kQueueSel = 0x030,
    kQueueNumMax = 0x034,
    kQueueNum = 0x038,
    kQueueReady = 0x044,
    kQueueNotify = 0x050,
    kInterruptStatus = 0x060,
    kInterruptAck = 0x064,
    kStatus = 0x070,
    kQueueDescLow = 0x080,
    kQueueDescHigh = 0x084,
    kQueueAvailLow = 0x090,
    kQueueAvailHigh = 0x094,
    kQueueUsedLow = 0x0a0,
    kQueueUsedHigh = 0x0a4,
    kConfigGeneration = 0x0fc,
    kConfig = 0x100,
};

constexpr std::uint32_t kMagic = 0x74726976;  // "virt"
constexpr std::uint64_t kF_RingEventIdx = 1ULL << 29;
constexpr std::uint64_t kF_Version1 = 1ULL << 32;
constexpr std::uint32_t kStatusFeaturesOk = 8;
constexpr std::uint32_t kIntVring = 1;
constexpr std::uint16_t kDescNext = 1;
constexpr std::uint16_t kDescWrite = 2;

struct Desc {
    std::uint64_t addr;
    std::uint32_t len;
    std::uint16_t flags;
    std::uint16_t next;
};
struct UsedElem {
    std::uint32_t id;
    std::uint32_t len;
};

struct Queue {
    std::uint32_t num_max = 0;
    std::uint32_t num = 0;
    std::uint32_t ready = 0;
    std::uint64_t desc = 0, avail = 0, used = 0;  // guest (= host) addresses
    std::uint16_t last_avail_idx = 0;
    std::uint16_t last_used_signaled = 0;

    Desc* desc_table() const { return reinterpret_cast<Desc*>(desc); }
    volatile std::uint16_t* avail_ring() const {  // flags, idx, ring[num], used_event
        return reinterpret_cast<volatile std::uint16_t*>(avail);
    }
    volatile std::uint16_t* used_hdr() const {  // flags, idx
        return reinterpret_cast<volatile std::uint16_t*>(used);
    }
    UsedElem* used_ring() const { return reinterpret_cast<UsedElem*>(used + 4); }

    std::uint16_t avail_idx() const { return avail_ring()[1]; }
    std::uint16_t avail_entry(std::uint16_t i) const { return avail_ring()[2 + (i & (num - 1))]; }
    std::uint16_t used_event() const { return avail_ring()[2 + num]; }
    std::uint16_t used_idx() const { return used_hdr()[1]; }
    void set_used_idx(std::uint16_t v) { used_hdr()[1] = v; }
    void set_avail_event(std::uint16_t v) {
        *reinterpret_cast<volatile std::uint16_t*>(&used_ring()[num]) = v;
    }
};

struct Buf {
    void* base;
    std::uint32_t len;
};

// Generic virtio-mmio transport. Subclasses provide config space and serve
// requests.
class Device {
public:
    virtual ~Device() = default;

    bool setup(std::uint32_t device_id, std::uint64_t features, int queues, std::uint32_t num_max) {
        device_id_ = device_id;
        device_features_ = features | kF_Version1 | kF_RingEventIdx;
        queues_.resize(queues);
        for (auto& q : queues_) q.num_max = num_max;

        irq_ = lkl_get_free_irq("virtio");
        if (irq_ < 0) return false;
        for (int i = 1; i < kIomemRegions; ++i) {
            if (!g_regions[i]) {
                g_regions[i] = this;
                base_ = static_cast<std::uint64_t>(i) << kIomemShift;
                return true;
            }
        }
        lkl_put_irq(irq_, "virtio");
        return false;
    }

    std::uint64_t base() const { return base_; }
    int irq() const { return irq_; }
    int mmio_size() const { return kConfig + config_len(); }

    int read(std::uint32_t off, void* out, int size) {
        if (off >= kConfig) {
            off -= kConfig;
            if (off + size > static_cast<std::uint32_t>(config_len())) return -1;
            std::memcpy(out, config() + off, size);
            return 0;
        }
        if (size != 4) return -1;
        std::uint32_t v;
        switch (off) {
            case kMagicValue: v = kMagic; break;
            case kVersion: v = 2; break;
            case kDeviceId: v = device_id_; break;
            case kVendorId: v = 0x554e4b; break;  // "UNK"
            case kDeviceFeatures:
                v = static_cast<std::uint32_t>(device_features_ >> (device_features_sel_ ? 32 : 0));
                break;
            case kQueueNumMax: v = queue().num_max; break;
            case kQueueReady: v = queue().ready; break;
            case kInterruptStatus: v = int_status_.load(); break;
            case kStatus: v = status_; break;
            case kConfigGeneration: v = 0; break;
            default: return -1;
        }
        std::memcpy(out, &v, 4);
        return 0;
    }

    int write(std::uint32_t off, const void* in, int size) {
        if (off >= kConfig) return -1;  // config space is read-only here
        if (size != 4) return -1;
        std::uint32_t v;
        std::memcpy(&v, in, 4);
        Queue& q = queue();
        switch (off) {
            case kDeviceFeaturesSel: device_features_sel_ = v; break;
            case kDriverFeaturesSel: driver_features_sel_ = v; break;
            case kDriverFeatures:
                if (driver_features_sel_)
                    driver_features_ = (driver_features_ & 0xffffffffULL) | (std::uint64_t(v) << 32);
                else
                    driver_features_ = (driver_features_ & ~0xffffffffULL) | v;
                break;
            case kQueueSel: queue_sel_ = v < queues_.size() ? v : 0; break;
            case kQueueNum: q.num = v; break;
            case kQueueReady: q.ready = v; break;
            case kQueueNotify:
                if (v < queues_.size()) notify(static_cast<int>(v));
                break;
            case kInterruptAck: int_status_ &= ~v; break;
            case kStatus:
                // FEATURES_OK only sticks when the driver took exactly what
                // we offered (we have no optional features).
                if ((v & kStatusFeaturesOk) && driver_features_ != device_features_)
                    v &= ~kStatusFeaturesOk;
                status_ = v;
                if (v == 0) reset();
                break;
            case kQueueDescLow: set_low(q.desc, v); break;
            case kQueueDescHigh: set_high(q.desc, v); break;
            case kQueueAvailLow: set_low(q.avail, v); break;
            case kQueueAvailHigh: set_high(q.avail, v); break;
            case kQueueUsedLow: set_low(q.used, v); break;
            case kQueueUsedHigh: set_high(q.used, v); break;
            default: return -1;
        }
        return 0;
    }

protected:
    // QUEUE_NOTIFY: by default every available request is served at once.
    virtual void notify(int qi) { process(qi); }
    virtual void on_reset() {}

    // Takes the next available buffer chain of queue qi, copies `len` bytes
    // into its device-writable part, and completes it. False when the driver
    // has posted no buffer.
    bool push(int qi, const void* data, std::size_t len) {
        Queue& q = queues_[qi];
        if (!q.ready || !q.num || q.last_avail_idx == q.avail_idx()) return false;
        std::atomic_thread_fence(std::memory_order_acquire);
        std::uint16_t head = q.avail_entry(q.last_avail_idx);
        auto* src = static_cast<const std::uint8_t*>(data);
        std::size_t left = len;
        std::uint32_t written = 0;
        std::uint16_t d = head;
        for (std::uint32_t n = 0; n < q.num && left; ++n) {
            const Desc& desc = q.desc_table()[d & (q.num - 1)];
            if (desc.flags & kDescWrite) {
                std::uint32_t c = static_cast<std::uint32_t>(std::min<std::size_t>(desc.len, left));
                host::commit_kernel_ram(reinterpret_cast<void*>(desc.addr), c);
                std::memcpy(reinterpret_cast<void*>(desc.addr), src, c);
                src += c;
                left -= c;
                written += c;
            }
            if (!(desc.flags & kDescNext)) break;
            d = desc.next;
        }
        complete(q, head, written, true);
        return true;
    }

    void process(int qi) {
        Queue& q = queues_[qi];
        if (!q.ready || !q.num) return;
        while (q.last_avail_idx != q.avail_idx()) {
            std::atomic_thread_fence(std::memory_order_acquire);
            std::uint16_t head = q.avail_entry(q.last_avail_idx);

            bufs_.clear();
            std::uint16_t d = head;
            for (std::uint32_t n = 0; n < q.num; ++n) {
                const Desc& desc = q.desc_table()[d & (q.num - 1)];
                bufs_.push_back({reinterpret_cast<void*>(desc.addr), desc.len});
                if (!(desc.flags & kDescNext)) break;
                d = desc.next;
            }
            std::uint32_t written = serve(bufs_);
            complete(q, head, written, false);
        }
    }

    std::vector<Queue> queues_;

    virtual const std::uint8_t* config() const = 0;
    virtual int config_len() const = 0;
    // Serves one request; returns the number of bytes written into
    // device-writable buffers.
    virtual std::uint32_t serve(std::vector<Buf>& bufs) = 0;

private:
    static void set_low(std::uint64_t& p, std::uint32_t v) { p = (p & ~0xffffffffULL) | v; }
    static void set_high(std::uint64_t& p, std::uint32_t v) {
        p = (p & 0xffffffffULL) | (std::uint64_t(v) << 32);
    }

    Queue& queue() { return queues_[queue_sel_]; }

    void reset() {
        for (auto& q : queues_) {
            std::uint32_t max = q.num_max;
            q = Queue{};
            q.num_max = max;
        }
        driver_features_ = 0;
        int_status_ = 0;
        on_reset();
    }

    void complete(Queue& q, std::uint16_t head, std::uint32_t written, bool always_signal) {
        std::uint16_t ui = q.used_idx();
        UsedElem& e = q.used_ring()[ui & (q.num - 1)];
        e.id = head;
        e.len = written;
        std::atomic_thread_fence(std::memory_order_release);
        q.set_used_idx(static_cast<std::uint16_t>(ui + 1));
        ++q.last_avail_idx;

        if (q.last_avail_idx == q.avail_idx()) q.set_avail_event(q.avail_idx());
        std::atomic_thread_fence(std::memory_order_seq_cst);

        // VIRTIO_RING_F_EVENT_IDX: interrupt only when the driver asked
        // for this used index, or when the ring has gone idle.
        std::uint16_t now = q.used_idx();
        std::uint16_t event = q.used_event();
        bool need = static_cast<std::uint16_t>(now - event - 1) <
                    static_cast<std::uint16_t>(now - q.last_used_signaled);
        if (need || always_signal || q.last_avail_idx == q.avail_idx()) {
            q.last_used_signaled = now;
            int_status_ |= kIntVring;
            lkl_trigger_irq(irq_);
        }
    }

    std::uint32_t device_id_ = 0;
    std::uint64_t device_features_ = 0, driver_features_ = 0;
    std::uint32_t device_features_sel_ = 0, driver_features_sel_ = 0;
    std::uint32_t queue_sel_ = 0;
    std::uint32_t status_ = 0;
    std::atomic<std::uint32_t> int_status_{0};
    std::vector<Buf> bufs_;
    std::uint64_t base_ = 0;
    int irq_ = -1;
};

// ---- virtio-blk ------------------------------------------------------------

constexpr std::uint32_t kIdBlock = 2;
constexpr std::uint64_t kBlkF_SegMax = 1ULL << 2;
constexpr std::uint64_t kBlkF_Ro = 1ULL << 5;
constexpr std::uint64_t kBlkF_Flush = 1ULL << 9;
constexpr std::uint32_t kQueueSize = 256;
constexpr std::uint32_t kSegMax = kQueueSize - 2;  // header + status take two

enum : std::uint32_t { kT_In = 0, kT_Out = 1, kT_Flush = 4, kT_GetId = 8 };
enum : std::uint8_t { kS_Ok = 0, kS_IoErr = 1, kS_Unsupp = 2 };

class BlockDevice final : public Device {
public:
    BlockDevice(HANDLE file, std::uint64_t bytes, bool ro, std::string serial)
        : file_(file), bytes_(bytes), ro_(ro), serial_(std::move(serial)) {
        std::uint64_t sectors = bytes / 512;
        std::uint32_t seg_max = kSegMax;
        std::memcpy(config_ + 0, &sectors, 8);   // capacity
        std::memcpy(config_ + 12, &seg_max, 4);  // seg_max
    }
    ~BlockDevice() override {
        if (!ro_) FlushFileBuffers(file_);
        CloseHandle(file_);
    }

    std::uint64_t features() const { return kBlkF_SegMax | kBlkF_Flush | (ro_ ? kBlkF_Ro : 0); }

protected:
    const std::uint8_t* config() const override { return config_; }
    int config_len() const override { return sizeof config_; }

    std::uint32_t serve(std::vector<Buf>& bufs) override {
        if (bufs.size() < 2 || bufs.front().len < 16 || bufs.back().len < 1) return 0;
        auto* status = static_cast<std::uint8_t*>(bufs.back().base);
        std::uint32_t type;
        std::uint64_t sector;
        std::memcpy(&type, bufs.front().base, 4);
        std::memcpy(&sector, static_cast<std::uint8_t*>(bufs.front().base) + 8, 8);

        std::uint32_t data = 0;
        std::uint8_t st = kS_Ok;
        std::uint64_t off = sector * 512;
        switch (type) {
            case kT_In:
            case kT_Out:
                for (std::size_t i = 1; i + 1 < bufs.size() && st == kS_Ok; ++i) {
                    st = transfer(type == kT_Out, off, bufs[i]);
                    off += bufs[i].len;
                    if (type == kT_In) data += bufs[i].len;
                }
                break;
            case kT_Flush:
                if (!ro_ && !FlushFileBuffers(file_)) st = kS_IoErr;
                break;
            case kT_GetId:
                if (bufs.size() >= 3) {
                    std::uint32_t n = std::min(bufs[1].len, 20u);
                    host::commit_kernel_ram(bufs[1].base, n);
                    std::memset(bufs[1].base, 0, n);
                    std::memcpy(bufs[1].base, serial_.data(), std::min<std::size_t>(n, serial_.size()));
                    data = n;
                }
                break;
            default:
                st = kS_Unsupp;
        }
        *status = st;
        return data + 1;
    }

private:
    std::uint8_t transfer(bool write, std::uint64_t off, const Buf& b) {
        if (write && ro_) return kS_IoErr;
        if (off > bytes_ || b.len > bytes_ - off) return kS_IoErr;
        // Page-cache pages may never have been touched; Win32 I/O into an
        // uncommitted page fails with ERROR_NOACCESS instead of faulting.
        if (!host::commit_kernel_ram(b.base, b.len)) return kS_IoErr;
        auto* p = static_cast<std::uint8_t*>(b.base);
        std::uint32_t left = b.len;
        while (left > 0) {
            OVERLAPPED ov{};
            ov.Offset = static_cast<DWORD>(off);
            ov.OffsetHigh = static_cast<DWORD>(off >> 32);
            DWORD done = 0;
            BOOL ok = write ? WriteFile(file_, p, left, &done, &ov) : ReadFile(file_, p, left, &done, &ov);
            if (!ok) {
                if (!write && GetLastError() == ERROR_HANDLE_EOF) done = 0;
                else return kS_IoErr;
            }
            if (done == 0) {
                if (write) return kS_IoErr;
                std::memset(p, 0, left);  // past the end of a short image
                break;
            }
            p += done;
            off += done;
            left -= done;
        }
        return kS_Ok;
    }

    HANDLE file_;
    std::uint64_t bytes_;
    bool ro_;
    std::string serial_;
    std::uint8_t config_[64] = {};
};

// ---- virtio-net ------------------------------------------------------------
// Queue 0 receives, queue 1 transmits. Frames go to and come from unet, the
// user-mode NAT. Every buffer starts with the 12-byte virtio_net_hdr_v1; no
// offloads are offered, so it is all zeros both ways.

constexpr std::uint32_t kIdNet = 1;
constexpr std::uint64_t kNetF_Mac = 1ULL << 5;
constexpr std::size_t kNetHdr = 12;

class NetDevice final : public Device {
public:
    NetDevice() { std::memcpy(config_, unet::kGuestMac, 6); }

    // From the NAT thread or an ICMP worker.
    void deliver(const std::uint8_t* frame, std::size_t len) {
        std::lock_guard<std::mutex> g(rx_mu_);
        if (pending_.size() >= 1024) pending_.pop_front();  // the driver is not taking frames
        std::vector<std::uint8_t> b(kNetHdr + len);
        std::memcpy(b.data() + kNetHdr, frame, len);
        pending_.push_back(std::move(b));
        flush_locked();
    }

protected:
    const std::uint8_t* config() const override { return config_; }
    int config_len() const override { return sizeof config_; }

    void notify(int qi) override {
        if (qi == 0) {
            std::lock_guard<std::mutex> g(rx_mu_);
            flush_locked();
        } else {
            process(qi);
        }
    }

    void on_reset() override {
        std::lock_guard<std::mutex> g(rx_mu_);
        pending_.clear();
    }

    std::uint32_t serve(std::vector<Buf>& bufs) override {
        frame_.clear();
        for (const Buf& b : bufs) {
            auto* p = static_cast<const std::uint8_t*>(b.base);
            frame_.insert(frame_.end(), p, p + b.len);
        }
        if (frame_.size() > kNetHdr) unet::from_guest(frame_.data() + kNetHdr, frame_.size() - kNetHdr);
        return 0;
    }

private:
    void flush_locked() {
        while (!pending_.empty() && push(0, pending_.front().data(), pending_.front().size())) pending_.pop_front();
    }

    std::uint8_t config_[8] = {};  // mac[6], status (unused: no VIRTIO_NET_F_STATUS)
    std::mutex rx_mu_;
    std::deque<std::vector<std::uint8_t>> pending_;
    std::vector<std::uint8_t> frame_;
};

NetDevice* g_net = nullptr;

std::vector<std::unique_ptr<Device>> g_devices;
std::vector<DiskInfo> g_disks;
std::string g_cmdline;

void* ioremap(lkl::klong addr, int size) {
    auto a = static_cast<std::uint64_t>(addr);
    std::uint64_t idx = a >> kIomemShift;
    std::uint64_t off = a & ((1ULL << kIomemShift) - 1);
    if (idx == 0 || idx >= kIomemRegions || !g_regions[idx]) return nullptr;
    if (off + size > static_cast<std::uint64_t>(g_regions[idx]->mmio_size())) return nullptr;
    return reinterpret_cast<void*>(addr);
}

int iomem_access(const volatile void* addr, void* val, int size, int write) {
    auto a = reinterpret_cast<std::uintptr_t>(addr);
    std::uintptr_t idx = a >> kIomemShift;
    auto off = static_cast<std::uint32_t>(a & ((1ULL << kIomemShift) - 1));
    if (idx == 0 || idx >= kIomemRegions || !g_regions[idx]) return -1;
    Device* d = g_regions[idx];
    return write ? d->write(off, val, size) : d->read(off, val, size);
}

}  // namespace

bool add_disk(const std::wstring& path, bool read_only, std::string* error) {
    DWORD access = GENERIC_READ | (read_only ? 0 : GENERIC_WRITE);
    HANDLE h = CreateFileW(path.c_str(), access, FILE_SHARE_READ | (read_only ? FILE_SHARE_WRITE : 0),
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        char buf[64];
        std::snprintf(buf, sizeof buf, "cannot open (Win32 error %lu)", GetLastError());
        *error = buf;
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart < 512) {
        CloseHandle(h);
        *error = "image is smaller than one sector";
        return false;
    }
    std::string name = "vd";
    name += static_cast<char>('a' + g_disks.size());
    auto dev = std::make_unique<BlockDevice>(h, static_cast<std::uint64_t>(size.QuadPart), read_only,
                                             "unkernel-" + name);
    if (!dev->setup(kIdBlock, dev->features(), 1, kQueueSize)) {
        *error = "no free IRQ or MMIO window";
        return false;
    }
    char arg[96];
    std::snprintf(arg, sizeof arg, " virtio_mmio.device=%d@0x%llx:%d", dev->mmio_size(),
                  static_cast<unsigned long long>(dev->base()), dev->irq());
    g_cmdline += arg;
    g_devices.push_back(std::move(dev));
    g_disks.push_back({path, name, static_cast<std::uint64_t>(size.QuadPart), read_only});
    return true;
}

bool add_net(const std::vector<unet::Forward>& forwards, std::string* error) {
    auto dev = std::make_unique<NetDevice>();
    if (!dev->setup(kIdNet, kNetF_Mac, 2, kQueueSize)) {
        *error = "no free IRQ or MMIO window";
        return false;
    }
    NetDevice* raw = dev.get();
    if (!unet::start([raw](const std::uint8_t* f, std::size_t n) { raw->deliver(f, n); }, forwards, error))
        return false;
    char arg[96];
    std::snprintf(arg, sizeof arg, " virtio_mmio.device=%d@0x%llx:%d", dev->mmio_size(),
                  static_cast<unsigned long long>(dev->base()), dev->irq());
    g_cmdline += arg;
    g_net = raw;
    g_devices.push_back(std::move(dev));
    return true;
}

bool has_net() { return g_net != nullptr; }

void install(lkl::host_operations* ops) {
    ops->ioremap = ioremap;
    ops->iomem_access = iomem_access;
    ops->virtio_devices = g_cmdline.empty() ? nullptr : g_cmdline.c_str();
}

const std::vector<DiskInfo>& disks() { return g_disks; }

void shutdown() {
    unet::stop();
    g_net = nullptr;
    for (auto& r : g_regions) r = nullptr;
    g_devices.clear();
}

}  // namespace virtio
