#include "initramfs.hpp"

#include <cstdint>
#include <map>
#include <utility>

#include "kernel.hpp"

namespace initramfs {
namespace {

bool parse_hex8(std::string_view s, std::uint32_t& out) {
    out = 0;
    for (char c : s) {
        out <<= 4;
        if (c >= '0' && c <= '9')
            out |= static_cast<std::uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f')
            out |= static_cast<std::uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            out |= static_cast<std::uint32_t>(c - 'A' + 10);
        else
            return false;
    }
    return true;
}

constexpr std::size_t align4(std::size_t v) { return (v + 3) & ~static_cast<std::size_t>(3); }

struct Header {
    std::uint32_t ino, mode, uid, gid, nlink, mtime, filesize, devmajor, devminor, rdevmajor,
        rdevminor, namesize, check;
};

std::string fail(std::string msg, std::size_t offset) {
    return msg + " at offset " + std::to_string(offset);
}

}  // namespace

Result unpack(std::string_view a) {
    Result res;
    if (a.size() >= 2 && static_cast<unsigned char>(a[0]) == 0x1f &&
        static_cast<unsigned char>(a[1]) == 0x8b) {
        res.error = "compressed (gzip) archives are not supported; build with mkinitramfs";
        return res;
    }

    std::map<std::pair<std::uint32_t, std::uint32_t>, std::string> hardlinks;
    std::size_t off = 0;
    for (;;) {
        if (off + 110 > a.size()) {
            res.error = fail("truncated header", off);
            return res;
        }
        std::string_view magic = a.substr(off, 6);
        if (magic != "070701" && magic != "070702") {
            res.error = fail("bad cpio magic", off);
            return res;
        }
        Header h{};
        std::uint32_t* fields[] = {&h.ino,      &h.mode,      &h.uid,       &h.gid,      &h.nlink,
                                   &h.mtime,    &h.filesize,  &h.devmajor,  &h.devminor, &h.rdevmajor,
                                   &h.rdevminor, &h.namesize, &h.check};
        for (std::size_t i = 0; i < 13; ++i) {
            if (!parse_hex8(a.substr(off + 6 + i * 8, 8), *fields[i])) {
                res.error = fail("bad header field", off);
                return res;
            }
        }
        std::size_t name_off = off + 110;
        if (h.namesize == 0 || name_off + h.namesize > a.size()) {
            res.error = fail("bad name size", off);
            return res;
        }
        std::string name(a.substr(name_off, h.namesize - 1));
        std::size_t data_off = align4(name_off + h.namesize);
        if (data_off + h.filesize > a.size()) {
            res.error = fail("truncated file data", off);
            return res;
        }
        std::string_view data = a.substr(data_off, h.filesize);
        off = align4(data_off + h.filesize);

        if (name == "TRAILER!!!") break;
        while (name.rfind("./", 0) == 0) name.erase(0, 2);
        while (!name.empty() && name[0] == '/') name.erase(0, 1);
        if (name.empty() || name == ".") continue;
        const std::string path = "/" + name;
        const char* p = path.c_str();
        const unsigned type = h.mode & lkl::kS_IFMT;
        const unsigned perm = h.mode & 07777;

        k::klong r = 0;
        switch (type) {
            case lkl::kS_IFDIR:
                r = k::mkdir(p, perm);
                if (r == -17) r = 0;  // EEXIST: rootfs already has /dev, /root, /init's parent
                break;
            case lkl::kS_IFREG: {
                k::unlink(p);
                // newc stores a hard-linked file's data once, usually on the
                // last of its names; the others come with size 0.
                auto key = std::make_pair(h.devmajor << 16 | h.devminor, h.ino);
                if (h.nlink > 1) {
                    auto it = hardlinks.find(key);
                    if (it != hardlinks.end()) {
                        r = k::link(it->second.c_str(), p);
                        if (r >= 0 && h.filesize > 0) r = k::write_file(path, data, false, perm);
                        break;
                    }
                    hardlinks.emplace(key, path);
                }
                r = k::write_file(path, data, false, perm);
                break;
            }
            case lkl::kS_IFLNK: {
                k::unlink(p);
                std::string target(data);
                r = k::symlink(target.c_str(), p);
                break;
            }
            case lkl::kS_IFCHR:
            case lkl::kS_IFBLK:
            case lkl::kS_IFIFO:
            case lkl::kS_IFSOCK:
                k::unlink(p);
                r = k::mknod(p, h.mode, lkl::makedev(h.rdevmajor, h.rdevminor));
                break;
            default:
                res.error = fail("unknown file type for " + path, off);
                return res;
        }
        if (r < 0) {
            res.error = path + ": " + k::strerror(r);
            return res;
        }
        k::lchown(p, h.uid, h.gid);
        if (type != lkl::kS_IFLNK) k::chmod(p, perm);
        lkl::timespec ts[2] = {{h.mtime, 0}, {h.mtime, 0}};
        k::utimens(p, ts);
        ++res.entries;
    }
    res.ok = true;
    return res;
}

}  // namespace initramfs
