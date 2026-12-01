#pragma once

#include <string>
#include <string_view>

namespace initramfs {

struct Result {
    bool ok = false;
    unsigned entries = 0;
    std::string error;
};

// Unpacks an uncompressed cpio "newc" archive (070701/070702) into the
// kernel's rootfs through syscalls, the way the kernel's own
// populate_rootfs() would for an initrd.
Result unpack(std::string_view archive);

}  // namespace initramfs
