// mkinitramfs: writes a Linux initramfs (cpio "newc") on Windows, no WSL.
//
// Input is a gen_init_cpio-style list (the format of the kernel's
// usr/gen_init_cpio), with paths relative to the list file:
//
//   dir   <name> <mode> <uid> <gid>
//   file  <name> <location> <mode> <uid> <gid>
//   slink <name> <target> <mode> <uid> <gid>
//   nod   <name> <mode> <uid> <gid> <c|b> <major> <minor>
//   pipe  <name> <mode> <uid> <gid>
//   sock  <name> <mode> <uid> <gid>
//   tree  <name> <location>          (extension: whole Windows directory;
//                                     dirs 0755, files 0644, *.sh and files
//                                     starting with "#!" 0755, owner 0:0)
//
// Device nodes and Unix modes cannot exist on NTFS, which is why the list
// describes them instead of a staging directory.
//
// Build: cl /std:c++17 /EHsc /O2 mkinitramfs.cpp
// Usage: mkinitramfs <list> <output.img>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr unsigned kIFDIR = 0040000, kIFREG = 0100000, kIFLNK = 0120000, kIFCHR = 0020000,
                   kIFBLK = 0060000, kIFIFO = 0010000, kIFSOCK = 0140000;

class CpioWriter {
public:
    explicit CpioWriter(std::uint32_t mtime) : mtime_(mtime) {}

    void add(std::string name, unsigned mode, unsigned uid, unsigned gid, const std::string& data = {},
             unsigned rmajor = 0, unsigned rminor = 0) {
        while (!name.empty() && name[0] == '/') name.erase(0, 1);
        if (name.empty()) name = ".";
        if (!names_.insert(name).second) throw std::runtime_error("duplicate entry: /" + name);
        char hdr[111];
        std::snprintf(hdr, sizeof hdr, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X", next_ino_++, mode,
                      uid, gid, (mode & 0170000) == kIFDIR ? 2u : 1u, mtime_, static_cast<unsigned>(data.size()), 0u,
                      0u, rmajor, rminor, static_cast<unsigned>(name.size() + 1), 0u);
        out_.append(hdr, 110);
        out_.append(name);
        out_.push_back('\0');
        pad();
        out_.append(data);
        pad();
        ++count_;
    }

    std::string finish() {
        add("TRAILER!!!", 0, 0, 0);
        // Pad to 512 bytes like GNU cpio; the kernel ignores trailing zeros.
        out_.resize((out_.size() + 511) / 512 * 512, '\0');
        return std::move(out_);
    }

    unsigned count() const { return count_; }

private:
    void pad() {
        while (out_.size() % 4) out_.push_back('\0');
    }
    std::string out_;
    std::set<std::string> names_;
    std::uint32_t mtime_;
    std::uint32_t next_ino_ = 721;
    unsigned count_ = 0;
};

std::string read_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot read " + p.string());
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

unsigned parse_mode(const std::string& s) { return static_cast<unsigned>(std::stoul(s, nullptr, 8)); }
unsigned parse_num(const std::string& s) { return static_cast<unsigned>(std::stoul(s, nullptr, 10)); }

void add_tree(CpioWriter& w, const std::string& name, const fs::path& dir) {
    std::vector<fs::directory_entry> entries;
    for (const auto& e : fs::directory_iterator(dir)) entries.push_back(e);
    std::sort(entries.begin(), entries.end(),
              [](const fs::directory_entry& a, const fs::directory_entry& b) { return a.path() < b.path(); });
    for (const auto& e : entries) {
        std::string child = name + "/" + e.path().filename().u8string();
        if (e.is_directory()) {
            w.add(child, kIFDIR | 0755, 0, 0);
            add_tree(w, child, e.path());
        } else {
            std::string data = read_file(e.path());
            bool exec = e.path().extension() == ".sh" || data.rfind("#!", 0) == 0;
            w.add(child, kIFREG | (exec ? 0755u : 0644u), 0, 0, data);
        }
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "usage: mkinitramfs <list-file> <output.img>\n";
        return 2;
    }
    try {
        const fs::path list = fs::u8path(argv[1]);
        const fs::path base = list.parent_path();
        std::uint32_t mtime = static_cast<std::uint32_t>(
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        if (const char* epoch = std::getenv("SOURCE_DATE_EPOCH")) mtime = static_cast<std::uint32_t>(std::stoul(epoch));
        CpioWriter w(mtime);

        std::ifstream in(list);
        if (!in) throw std::runtime_error("cannot read " + list.string());
        std::string line;
        unsigned lineno = 0;
        while (std::getline(in, line)) {
            ++lineno;
            if (!line.empty() && line.back() == '\r') line.pop_back();
            std::istringstream ls(line);
            std::vector<std::string> f;
            for (std::string tok; ls >> tok;) {
                if (tok[0] == '#') break;
                f.push_back(tok);
            }
            if (f.empty()) continue;
            auto need = [&](std::size_t n) {
                if (f.size() < n)
                    throw std::runtime_error(list.string() + ":" + std::to_string(lineno) + ": too few fields for " + f[0]);
            };
            const std::string& kind = f[0];
            if (kind == "dir") {
                need(5);
                w.add(f[1], kIFDIR | parse_mode(f[2]), parse_num(f[3]), parse_num(f[4]));
            } else if (kind == "file") {
                need(6);
                w.add(f[1], kIFREG | parse_mode(f[3]), parse_num(f[4]), parse_num(f[5]), read_file(base / fs::u8path(f[2])));
            } else if (kind == "slink") {
                need(6);
                w.add(f[1], kIFLNK | parse_mode(f[3]), parse_num(f[4]), parse_num(f[5]), f[2]);
            } else if (kind == "nod") {
                need(8);
                unsigned type = f[5] == "c" ? kIFCHR : f[5] == "b" ? kIFBLK : 0;
                if (!type) throw std::runtime_error(list.string() + ":" + std::to_string(lineno) + ": nod type must be c or b");
                w.add(f[1], type | parse_mode(f[2]), parse_num(f[3]), parse_num(f[4]), {}, parse_num(f[6]), parse_num(f[7]));
            } else if (kind == "pipe" || kind == "sock") {
                need(5);
                w.add(f[1], (kind == "pipe" ? kIFIFO : kIFSOCK) | parse_mode(f[2]), parse_num(f[3]), parse_num(f[4]));
            } else if (kind == "tree") {
                need(3);
                add_tree(w, f[1], base / fs::u8path(f[2]));
            } else {
                throw std::runtime_error(list.string() + ":" + std::to_string(lineno) + ": unknown entry type " + kind);
            }
        }
        const unsigned entries = w.count();
        std::string img = w.finish();
        std::ofstream out(fs::u8path(argv[2]), std::ios::binary | std::ios::trunc);
        out.write(img.data(), static_cast<std::streamsize>(img.size()));
        if (!out) throw std::runtime_error(std::string("cannot write ") + argv[2]);
        std::cout << argv[2] << ": " << entries << " entries, " << img.size() << " bytes (cpio newc)\n";
    } catch (const std::exception& e) {
        std::cerr << "mkinitramfs: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
