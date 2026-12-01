// ush parser and executor: words, quoting, $variables, globs, pipelines
// (buffered: there is one process), && / || / ;, and < > >> 2> 2>&1
// redirections into the kernel file system.
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include "shell.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <memory>

#include "host.hpp"
#include "kernel.hpp"
#include "linux/lx_run.hpp"
#include "shell_util.hpp"

namespace ush {

volatile bool g_interrupted = false;

namespace {

enum class Tok { Word, Pipe, And, Or, Semi, In, Out, Append, Err, ErrAppend, ErrToOut };

struct Word {
    std::string text;
    bool glob = false;  // contains an unquoted * ? or [
};

struct Token {
    Tok type;
    Word word;
};

struct Redir {
    Tok type;
    std::string target;
};

struct Command {
    std::vector<Word> words;
    std::vector<Redir> redirs;
};

struct Pipeline {
    Tok op = Tok::Semi;  // how it connects to the previous pipeline
    std::vector<Command> commands;
};

bool is_name_char(char c, bool first) {
    return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (!first && c >= '0' && c <= '9');
}

class ConsoleOut : public Out {
public:
    ConsoleOut() {
        tty = host::console_is_tty();
        console = true;
    }
    void write(std::string_view s) override { host::console_write(s.data(), s.size()); }
};

class StringOut : public Out {
public:
    std::string buf;
    void write(std::string_view s) override { buf.append(s); }
};

class FdOut : public Out {
public:
    explicit FdOut(int fd) : fd_(fd) {}
    ~FdOut() override { k::close(fd_); }
    void write(std::string_view s) override {
        std::size_t off = 0;
        while (off < s.size()) {
            k::klong r = k::write(fd_, s.data() + off, s.size() - off);
            if (r <= 0) return;
            off += static_cast<std::size_t>(r);
        }
    }

private:
    int fd_;
};

}  // namespace

Shell::Shell() {
    vars_["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    vars_["HOME"] = "/root";
    vars_["SHELL"] = "/bin/sh";
    vars_["USER"] = "root";
    vars_["PS1"] = "";

    builtins_ = {
        {"help", {&Shell::b_help, "help [command]", "list commands or show one command's usage"}},
        {"echo", {&Shell::b_echo, "echo [-n] [-e] [args...]", "print arguments"}},
        {"cat", {&Shell::b_cat, "cat [files...]", "print files (or stdin)"}},
        {"ls", {&Shell::b_ls, "ls [-l] [-a] [-1] [paths...]", "list directory contents"}},
        {"cd", {&Shell::b_cd, "cd [dir]", "change directory (chdir)"}},
        {"pwd", {&Shell::b_pwd, "pwd", "print working directory (getcwd)"}},
        {"mkdir", {&Shell::b_mkdir, "mkdir [-p] dirs...", "create directories (mkdirat)"}},
        {"rmdir", {&Shell::b_rmdir, "rmdir dirs...", "remove empty directories"}},
        {"rm", {&Shell::b_rm, "rm [-r] [-f] paths...", "remove files (unlinkat)"}},
        {"touch", {&Shell::b_touch, "touch files...", "create files / update times"}},
        {"cp", {&Shell::b_cp, "cp [-r] src... dst", "copy files"}},
        {"mv", {&Shell::b_mv, "mv src... dst", "move / rename (renameat2)"}},
        {"ln", {&Shell::b_ln, "ln [-s] target name", "make hard or symbolic links"}},
        {"readlink", {&Shell::b_readlink, "readlink path", "print a symlink target"}},
        {"stat", {&Shell::b_stat, "stat paths...", "show inode details (newfstatat)"}},
        {"chmod", {&Shell::b_chmod, "chmod MODE paths...", "change mode (octal)"}},
        {"chown", {&Shell::b_chown, "chown UID[:GID] paths...", "change owner"}},
        {"mknod", {&Shell::b_mknod, "mknod path c|b|p [major minor]", "make a device node / fifo"}},
        {"truncate", {&Shell::b_truncate, "truncate -s SIZE files...", "set file size"}},
        {"mount", {&Shell::b_mount, "mount [-t type] [-o opts] [src] dir", "mount a file system (type auto-detected; no args: list)"}},
        {"chroot", {&Shell::b_chroot, "chroot dir", "change the root directory of the shell"}},
        {"switch_root", {&Shell::b_switch_root, "switch_root dir", "make dir the root (moves /proc /sys /dev /tmp /run)"}},
        {"lsblk", {&Shell::b_lsblk, "lsblk", "block devices and their mounts (/sys/block)"}},
        {"umount", {&Shell::b_umount, "umount [-l] dir", "unmount (umount2)"}},
        {"df", {&Shell::b_df, "df", "file system usage (statfs)"}},
        {"free", {&Shell::b_free, "free", "memory usage (sysinfo) + host RAM actually committed"}},
        {"uptime", {&Shell::b_uptime, "uptime", "time since boot"}},
        {"uname", {&Shell::b_uname, "uname [-a|-s|-n|-r|-v|-m]", "kernel identification"}},
        {"hostname", {&Shell::b_hostname, "hostname [name]", "show or set the host name"}},
        {"dmesg", {&Shell::b_dmesg, "dmesg", "kernel ring buffer (syslog)"}},
        {"ps", {&Shell::b_ps, "ps", "kernel tasks from /proc"}},
        {"kill", {&Shell::b_kill, "kill [-SIG] pid...", "send a signal"}},
        {"sync", {&Shell::b_sync, "sync", "flush file systems"}},
        {"date", {&Shell::b_date, "date", "current time (clock_gettime)"}},
        {"sleep", {&Shell::b_sleep, "sleep SECONDS", "sleep inside the kernel (nanosleep)"}},
        {"env", {&Shell::b_env, "env", "list variables"}},
        {"export", {&Shell::b_export, "export NAME=VALUE...", "set variables"}},
        {"set", {&Shell::b_export, "set NAME=VALUE...", "set variables"}},
        {"unset", {&Shell::b_unset, "unset NAME...", "remove variables"}},
        {"clear", {&Shell::b_clear, "clear", "clear the screen"}},
        {"true", {&Shell::b_true, "true", "succeed"}},
        {"false", {&Shell::b_false, "false", "fail"}},
        {"exit", {&Shell::b_exit, "exit [status]", "leave a script, or power off at top level"}},
        {"poweroff", {&Shell::b_poweroff, "poweroff", "sync, halt the kernel and quit"}},
        {"halt", {&Shell::b_poweroff, "halt", "same as poweroff"}},
        {"reboot", {&Shell::b_poweroff, "reboot", "same as poweroff"}},
        {"wc", {&Shell::b_wc, "wc [-l|-w|-c] [files...]", "count lines, words, bytes"}},
        {"head", {&Shell::b_head, "head [-n N] [files...]", "first lines"}},
        {"tail", {&Shell::b_tail, "tail [-n N] [files...]", "last lines"}},
        {"grep", {&Shell::b_grep, "grep [-i] [-v] [-n] [-c] TEXT [files...]", "match lines containing TEXT"}},
        {"hexdump", {&Shell::b_hexdump, "hexdump [files...]", "canonical hex + ASCII dump"}},
        {"xxd", {&Shell::b_hexdump, "xxd [files...]", "same as hexdump"}},
        {"tee", {&Shell::b_tee, "tee [-a] files...", "copy stdin to files and stdout"}},
        {"tree", {&Shell::b_tree, "tree [dir]", "directory tree"}},
        {"find", {&Shell::b_find, "find [dir] [-name PATTERN] [-type f|d|l]", "walk a directory tree"}},
        {"sysctl", {&Shell::b_sysctl, "sysctl [-a] [key[=value]...]", "read/write /proc/sys"}},
        {"which", {&Shell::b_which, "which names...", "locate a command"}},
        {"type", {&Shell::b_which, "type names...", "locate a command"}},
        {"source", {&Shell::b_source, "source FILE [args]", "run a script in this shell"}},
        {".", {&Shell::b_source, ". FILE [args]", "run a script in this shell"}},
        {"sh", {&Shell::b_sh, "sh FILE [args] | sh -c CMD", "run a script file or a command string"}},
        {"win2lx", {&Shell::b_win2lx, "win2lx WINDOWS_FILE LINUX_PATH", "copy a Windows file into the kernel"}},
        {"lx2win", {&Shell::b_lx2win, "lx2win LINUX_FILE WINDOWS_PATH", "copy a kernel file out to Windows"}},
        {"syscall", {&Shell::b_syscall, "syscall NAME|NR [int|str|@N]...", "raw Linux syscall (@N = N-byte buffer, dumped after)"}},
    };
}

std::string Shell::get_var(const std::string& name) const {
    if (name == "?") return std::to_string(last_status_);
    if (name == "$") return "1";
    if (!positional_.empty()) {
        const Args& p = positional_.back();
        if (name == "#") return std::to_string(p.size() - 1);
        if (name == "@" || name == "*") {
            std::string all;
            for (std::size_t i = 1; i < p.size(); ++i) all += (i > 1 ? " " : "") + p[i];
            return all;
        }
        if (name.size() == 1 && name[0] >= '0' && name[0] <= '9') {
            std::size_t i = static_cast<std::size_t>(name[0] - '0');
            return i < p.size() ? p[i] : "";
        }
    } else if (name == "#") {
        return "0";
    } else if (name == "0") {
        return "ush";
    }
    auto it = vars_.find(name);
    return it == vars_.end() ? "" : it->second;
}

int Shell::run_line(const std::string& line) {
    // ---- tokenize --------------------------------------------------------
    std::vector<Token> toks;
    Word cur;
    bool in_word = false;
    auto flush = [&] {
        if (in_word) toks.push_back({Tok::Word, cur});
        cur = Word{};
        in_word = false;
    };
    auto expand_var = [&](std::size_t& i) {
        // line[i] == '$'
        std::size_t j = i + 1;
        if (j < line.size() && line[j] == '{') {
            std::size_t end = line.find('}', j);
            if (end == std::string::npos) {
                cur.text += '$';
                return;
            }
            cur.text += get_var(line.substr(j + 1, end - j - 1));
            i = end;
            return;
        }
        if (j < line.size() && (line[j] == '?' || line[j] == '$' || line[j] == '#' || line[j] == '@' ||
                                line[j] == '*' || (line[j] >= '0' && line[j] <= '9'))) {
            cur.text += get_var(std::string(1, line[j]));
            i = j;
            return;
        }
        std::size_t e = j;
        while (e < line.size() && is_name_char(line[e], e == j)) ++e;
        if (e == j) {
            cur.text += '$';
            return;
        }
        cur.text += get_var(line.substr(j, e - j));
        i = e - 1;
    };

    for (std::size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        char n = i + 1 < line.size() ? line[i + 1] : '\0';
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            flush();
        } else if (c == '#' && !in_word) {
            break;
        } else if (c == '|') {
            flush();
            if (n == '|') {
                toks.push_back({Tok::Or, {}});
                ++i;
            } else {
                toks.push_back({Tok::Pipe, {}});
            }
        } else if (c == '&') {
            flush();
            if (n != '&') {
                host::console_write("ush: background jobs (&) are not supported\n", 44);
                return last_status_ = 2;
            }
            toks.push_back({Tok::And, {}});
            ++i;
        } else if (c == ';') {
            flush();
            toks.push_back({Tok::Semi, {}});
        } else if (c == '2' && !in_word && n == '>') {
            if (line.compare(i, 4, "2>&1") == 0) {
                toks.push_back({Tok::ErrToOut, {}});
                i += 3;
            } else if (line.compare(i, 3, "2>>") == 0) {
                toks.push_back({Tok::ErrAppend, {}});
                i += 2;
            } else {
                toks.push_back({Tok::Err, {}});
                i += 1;
            }
        } else if (c == '>') {
            flush();
            if (n == '>') {
                toks.push_back({Tok::Append, {}});
                ++i;
            } else {
                toks.push_back({Tok::Out, {}});
            }
        } else if (c == '<') {
            flush();
            toks.push_back({Tok::In, {}});
        } else if (c == '\'') {
            in_word = true;
            std::size_t end = line.find('\'', i + 1);
            if (end == std::string::npos) {
                host::console_write("ush: unterminated '\n", 20);
                return last_status_ = 2;
            }
            cur.text += line.substr(i + 1, end - i - 1);
            i = end;
        } else if (c == '"') {
            in_word = true;
            std::size_t j = i + 1;
            for (; j < line.size() && line[j] != '"'; ++j) {
                if (line[j] == '\\' && j + 1 < line.size() &&
                    (line[j + 1] == '"' || line[j + 1] == '\\' || line[j + 1] == '$')) {
                    cur.text += line[++j];
                } else if (line[j] == '$') {
                    expand_var(j);
                } else {
                    cur.text += line[j];
                }
            }
            if (j >= line.size()) {
                host::console_write("ush: unterminated \"\n", 20);
                return last_status_ = 2;
            }
            i = j;
        } else if (c == '\\') {
            // Escape only shell-special characters, so Windows paths such as
            // C:\Users\me\file.txt (win2lx / lx2win) work unquoted.
            in_word = true;
            if (n && std::strchr(" \t\\'\"$|&;<>#*?[~", n))
                cur.text += line[++i];
            else
                cur.text += '\\';
        } else if (c == '$') {
            in_word = true;
            expand_var(i);
        } else if (c == '~' && !in_word && (n == '/' || n == '\0' || n == ' ')) {
            in_word = true;
            cur.text += get_var("HOME");
        } else {
            in_word = true;
            if (c == '*' || c == '?' || c == '[') cur.glob = true;
            cur.text += c;
        }
    }
    flush();

    // ---- parse -----------------------------------------------------------
    std::vector<Pipeline> list;
    list.push_back({});
    list.back().commands.push_back({});
    for (std::size_t i = 0; i < toks.size(); ++i) {
        Token& t = toks[i];
        Pipeline& pl = list.back();
        Command& cmd = pl.commands.back();
        switch (t.type) {
            case Tok::Word:
                cmd.words.push_back(t.word);
                break;
            case Tok::Pipe:
                if (cmd.words.empty()) {
                    host::console_write("ush: syntax error near |\n", 25);
                    return last_status_ = 2;
                }
                pl.commands.push_back({});
                break;
            case Tok::And:
            case Tok::Or:
            case Tok::Semi:
                if (cmd.words.empty() && t.type != Tok::Semi) {
                    host::console_write("ush: syntax error near && / ||\n", 31);
                    return last_status_ = 2;
                }
                list.push_back({t.type, {Command{}}});
                break;
            case Tok::ErrToOut:
                cmd.redirs.push_back({t.type, {}});
                break;
            default:  // redirections with a target word
                if (i + 1 >= toks.size() || toks[i + 1].type != Tok::Word) {
                    host::console_write("ush: missing redirection target\n", 32);
                    return last_status_ = 2;
                }
                cmd.redirs.push_back({t.type, toks[++i].word.text});
                break;
        }
    }

    // ---- execute ---------------------------------------------------------
    ConsoleOut console;
    for (Pipeline& pl : list) {
        if (pl.commands.size() == 1 && pl.commands[0].words.empty() && pl.commands[0].redirs.empty())
            continue;
        if (pl.op == Tok::And && last_status_ != 0) continue;
        if (pl.op == Tok::Or && last_status_ == 0) continue;

        std::string piped;
        bool have_piped = false;
        int status = 0;
        for (std::size_t ci = 0; ci < pl.commands.size(); ++ci) {
            Command& cmd = pl.commands[ci];
            const bool last = ci + 1 == pl.commands.size();

            Args argv;
            std::size_t first = 0;
            // Leading NAME=VALUE words with no command set shell variables.
            while (first < cmd.words.size()) {
                const std::string& w = cmd.words[first].text;
                std::size_t eq = w.find('=');
                if (eq == std::string::npos || eq == 0 || !is_name_char(w[0], true)) break;
                bool ok = std::all_of(w.begin(), w.begin() + static_cast<long>(eq),
                                      [](char ch) { return is_name_char(ch, false); });
                if (!ok) break;
                ++first;
            }
            if (first == cmd.words.size()) {
                for (const Word& w : cmd.words) {
                    std::size_t eq = w.text.find('=');
                    vars_[w.text.substr(0, eq)] = w.text.substr(eq + 1);
                }
                status = 0;
                continue;
            }
            for (std::size_t wi = 0; wi < cmd.words.size(); ++wi) {
                const Word& w = cmd.words[wi];
                if (w.glob) {
                    std::vector<std::string> matches = util::glob(w.text);
                    if (!matches.empty()) {
                        argv.insert(argv.end(), matches.begin(), matches.end());
                        continue;
                    }
                }
                argv.push_back(w.text);
            }

            Io io;
            std::string in_buf;
            if (have_piped) io.in = &piped;
            StringOut pipe_out;
            std::unique_ptr<Out> file_out, file_err;
            io.out = last ? static_cast<Out*>(&console) : &pipe_out;
            io.err = &console;
            bool redir_failed = false;
            for (const Redir& r : cmd.redirs) {
                if (r.type == Tok::In) {
                    k::klong rr = k::read_file(r.target, in_buf);
                    if (rr < 0) {
                        console.write("ush: " + r.target + ": " + k::strerror(rr) + "\n");
                        redir_failed = true;
                        break;
                    }
                    io.in = &in_buf;
                } else if (r.type == Tok::ErrToOut) {
                    io.err = io.out;
                } else {
                    const bool append = r.type == Tok::Append || r.type == Tok::ErrAppend;
                    int flags = lkl::kO_WRONLY | lkl::kO_CREAT | lkl::kO_CLOEXEC |
                                (append ? lkl::kO_APPEND : lkl::kO_TRUNC);
                    k::klong fd = k::open(r.target.c_str(), flags, 0644);
                    if (fd < 0) {
                        console.write("ush: " + r.target + ": " + k::strerror(fd) + "\n");
                        redir_failed = true;
                        break;
                    }
                    auto o = std::make_unique<FdOut>(static_cast<int>(fd));
                    if (r.type == Tok::Out || r.type == Tok::Append) {
                        io.out = o.get();
                        file_out = std::move(o);
                    } else {
                        io.err = o.get();
                        file_err = std::move(o);
                    }
                }
            }
            if (redir_failed) {
                status = 1;
            } else {
                g_interrupted = false;
                status = run_command(argv, io);
            }
            piped = std::move(pipe_out.buf);
            have_piped = true;
            if (exit_requested_ || script_return_) break;
        }
        last_status_ = status;
        if (exit_requested_ || script_return_) break;
    }
    return last_status_;
}

namespace {

// First bytes of a file, or empty when it cannot be read.
std::string file_head(const std::string& path) {
    std::string head;
    k::klong fd = k::open(path.c_str(), lkl::kO_RDONLY | lkl::kO_CLOEXEC);
    if (fd < 0) return head;
    char buf[128];
    k::klong n = k::read(static_cast<int>(fd), buf, sizeof buf);
    k::close(static_cast<int>(fd));
    if (n > 0) head.assign(buf, static_cast<std::size_t>(n));
    return head;
}

// The interpreter path of a "#!" line, or empty.
std::string shebang_interp(const std::string& head) {
    if (head.compare(0, 2, "#!") != 0) return {};
    std::string interp = head.substr(2, head.find('\n') - 2);
    interp.erase(0, interp.find_first_not_of(" \t"));
    return interp.substr(0, interp.find_first_of(" \t\r"));
}

// Builtins that only make sense inside ush (shell state, host bridges, boot).
// Every other builtin yields to a real Linux program of the same name.
bool intrinsic(const std::string& name) {
    static const char* const names[] = {
        "help", "echo", "cd", "pwd", "export", "set", "unset", "clear", "true", "false",
        "exit", "poweroff", "halt", "reboot", "which", "type", "source", ".", "sh",
        "win2lx", "lx2win", "syscall", "chroot", "switch_root", "mount", "umount",
    };
    for (const char* n : names)
        if (name == n) return true;
    return false;
}

}  // namespace

bool Shell::runs_natively(const std::string& path) {
    std::string head = file_head(path);
    if (lx::is_elf(head)) return true;
    std::string interp = shebang_interp(head);
    return !interp.empty() && lx::is_elf(file_head(interp));
}

int Shell::run_command(Args& argv, Io& io) {
    if (argv.empty()) return 0;
    if (argv[0] == "builtin") {  // builtin NAME ARGS...: ush's own command, never the program
        if (argv.size() < 2) return 0;
        Args rest(argv.begin() + 1, argv.end());
        auto b = builtins_.find(rest[0]);
        if (b == builtins_.end()) {
            io.eprint("ush: builtin: " + rest[0] + ": not a builtin\n");
            return 1;
        }
        return (this->*(b->second.fn))(rest, io);
    }
    auto it = builtins_.find(argv[0]);
    if (it != builtins_.end()) {
        if (!intrinsic(argv[0])) {
            std::string path = util::find_in_path(argv[0], get_var("PATH"));
            if (!path.empty() && runs_natively(path)) return run_external(argv, io);
        }
        return (this->*(it->second.fn))(argv, io);
    }
    return run_external(argv, io);
}

int Shell::run_external(Args& argv, Io& io) {
    std::string path = util::find_in_path(argv[0], get_var("PATH"));
    if (path.empty()) {
        io.eprint("ush: " + argv[0] + ": command not found\n");
        return 127;
    }
    k::klong fd = k::open(path.c_str(), lkl::kO_RDONLY | lkl::kO_CLOEXEC);
    if (fd < 0) {
        io.eprint("ush: " + path + ": " + k::strerror(fd) + "\n");
        return 126;
    }
    k::close(static_cast<int>(fd));
    std::string head = file_head(path);
    bool elf = lx::is_elf(head);
    if (!elf && head.compare(0, 2, "#!") == 0) {
        std::string interp = shebang_interp(head);
        if (lx::is_elf(file_head(interp))) {
            elf = true;  // a real interpreter in the file system: the ELF runtime runs the script
        } else {
            std::string base = interp.substr(interp.rfind('/') + 1);
            if (base != "sh" && base != "ush" && base != "ash" && base != "bash") {
                io.eprint("ush: " + path + ": bad interpreter " + interp + "\n");
                return 126;
            }
        }
    }
    if (elf) return run_program(path, argv, io);
    Args args = argv;
    args[0] = path;
    return run_script(path, args);
}

int Shell::run_program(const std::string& path, const Args& argv, Io& io) {
    lx::RunSpec rs;
    rs.path = path;
    rs.argv = argv;
    bool have_term = false;
    for (const auto& [key, value] : vars_) {
        if (key == "PS1") continue;  // ush's own prompt; it would leak into bash
        if (key == "TERM") have_term = true;
        rs.envp.push_back(key + "=" + value);
    }
    if (!have_term) rs.envp.push_back("TERM=xterm-256color");
    rs.console = io.in == nullptr && io.out->console && io.err->console;
    rs.input = io.in;
    Out* out = io.out;
    Out* err = io.err;
    rs.out = [out](std::string_view s) { out->write(s); };
    if (err != out) rs.err = [err](std::string_view s) { err->write(s); };
    rs.interrupted = [] { return g_interrupted; };
    std::string what;
    int st = lx::run(rs, &what);
    if (st < 0) {
        io.eprint("ush: " + what + ": " + k::strerror(st) + "\n");
        return st == -2 ? 127 : 126;
    }
    return st;
}

int Shell::run_script(const std::string& path, const Args& args) {
    std::string text;
    k::klong r = k::read_file(path, text);
    if (r < 0) {
        std::string msg = "ush: " + path + ": " + k::strerror(r) + "\n";
        host::console_write(msg.data(), msg.size());
        return 127;
    }
    positional_.push_back(args);
    ++script_depth_;
    int status = 0;
    std::string pending;
    std::size_t pos = 0;
    while (pos < text.size() && !exit_requested_ && !script_return_) {
        std::size_t nl = text.find('\n', pos);
        std::string line = text.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
        pos = nl == std::string::npos ? text.size() : nl + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty() && line.back() == '\\') {
            line.pop_back();
            pending += line;
            continue;
        }
        status = run_line(pending + line);
        pending.clear();
    }
    --script_depth_;
    positional_.pop_back();
    if (script_return_) {
        script_return_ = false;
        status = last_status_;
    }
    return last_status_ = status;
}

std::string Shell::prompt() {
    lkl::utsname u{};
    k::uname(&u);
    char cwd[512] = "?";
    if (k::getcwd(cwd, sizeof cwd) < 0) std::snprintf(cwd, sizeof cwd, "?");
    std::string dir = cwd;
    const std::string home = get_var("HOME");
    if (!home.empty() && dir.compare(0, home.size(), home) == 0 &&
        (dir.size() == home.size() || dir[home.size()] == '/'))
        dir = "~" + dir.substr(home.size());
    if (!host::console_is_tty()) return std::string("root@") + u.nodename + ":" + dir + "# ";
    return std::string("\x1b[1;32mroot@") + u.nodename + "\x1b[0m:\x1b[1;34m" + dir + "\x1b[0m# ";
}

namespace {
BOOL WINAPI on_ctrl(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) {
        g_interrupted = true;
        return TRUE;
    }
    return FALSE;
}
}  // namespace

void Shell::repl() {
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    const bool console = GetConsoleMode(in, &mode) != 0;
    SetConsoleCtrlHandler(on_ctrl, TRUE);

    std::string carry;  // bytes read past the current line
    bool first_read = true;
    for (;;) {
        std::string p = prompt();
        host::console_write(p.data(), p.size());

        std::string line;
        bool eof = false;
        for (;;) {
            std::size_t nl = carry.find('\n');
            if (nl != std::string::npos) {
                line = carry.substr(0, nl);
                carry.erase(0, nl + 1);
                break;
            }
            char buf[4096];
            DWORD got = 0;
            if (!ReadFile(in, buf, sizeof buf, &got, nullptr)) {
                if (GetLastError() == ERROR_OPERATION_ABORTED) {  // Ctrl+C at the prompt
                    carry.clear();
                    host::console_write("^C\n", 3);
                    line.clear();
                    break;
                }
                eof = true;
            } else if (got == 0) {
                // Ctrl+C ends a console ReadFile with 0 bytes, but the handler
                // runs on its own thread and may not have flagged it yet.
                for (int i = 0; console && !g_interrupted && i < 10; ++i) Sleep(10);
                if (console && g_interrupted) {
                    g_interrupted = false;
                    carry.clear();
                    host::console_write("^C\n", 3);
                    break;
                }
                eof = true;
            }
            if (eof) {
                line = carry;
                carry.clear();
                break;
            }
            carry.append(buf, got);
            // Windows PowerShell pipes text with a UTF-8 byte order mark.
            if (first_read && carry.compare(0, 3, "\xEF\xBB\xBF") == 0) carry.erase(0, 3);
            first_read = false;
        }
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!console) {  // echo piped input so transcripts read like a session
            host::console_write(line.data(), line.size());
            host::console_write("\n", 1);
        }
        if (eof && line.empty()) {
            if (console) host::console_write("\n", 1);
            break;
        }
        run_line(line);
        if (exit_requested_ || eof) break;
    }
}

}  // namespace ush
