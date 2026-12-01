// Host-side virtio devices for lkl.o: virtio-mmio transport + virtio-blk
// backed by an ordinary Windows file.
//
// LKL has no real bus. The kernel's virtio_mmio driver is pointed at fake
// MMIO windows ("virtio_mmio.device=SIZE@BASE:IRQ" on the command line);
// every readl/writel on such a window comes back to the host through
// lkl_host_operations::iomem_access, which dispatches it to the device here.
// Rings live in kernel RAM, so the device reads descriptors directly.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "lkl_abi.hpp"
#include "unet.hpp"

namespace virtio {

struct DiskInfo {
    std::wstring path;
    std::string name;      // vda, vdb, ...
    std::uint64_t bytes = 0;
    bool read_only = false;
};

// Opens a disk image and creates its virtio-blk device. Call before boot;
// disks become /dev/vda, /dev/vdb, ... in the order they are added.
bool add_disk(const std::wstring& path, bool read_only, std::string* error);

// Creates the virtio-net device (eth0) and starts the user-mode NAT behind it.
bool add_net(const std::vector<unet::Forward>& forwards, std::string* error);
bool has_net();

// Points ioremap/iomem_access/virtio_devices of the host ops at this module.
// Call after the last add_disk() and before lkl_start_kernel().
void install(lkl::host_operations* ops);

const std::vector<DiskInfo>& disks();

// Flushes and closes every disk image. Call after the kernel has halted.
void shutdown();

}  // namespace virtio
