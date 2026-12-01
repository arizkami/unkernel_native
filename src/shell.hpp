// ush: the unkernel shell. Runs on the Windows side, in the context of the
// Linux init process (pid 1), and implements its builtins as sequences of
// Linux syscalls into lkl.o. External commands are x86-64 Linux ELF
// programs, run natively by the ELF runtime (src/linux), and `#!` scripts.
#pragma once

#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace ush {

struct Out {
    virtual ~Out() = default;
    virtual void write(std::string_view s) = 0;
    bool tty = false;      // ANSI colors allowed
    bool console = false;  // writes go straight to the Windows console
};

struct Io {
    const std::string* in = nullptr;  // piped or redirected stdin, if any
    Out* out = nullptr;
    Out* err = nullptr;
    void print(std::string_view s) const { out->write(s); }
    void eprint(std::string_view s) const { err->write(s); }
};

using Args = std::vector<std::string>;

class Shell {
public:
    Shell();

    // Runs one line of input (lists, pipelines, redirections).
    int run_line(const std::string& line);
    // Runs a script stored in the kernel file system.
    int run_script(const std::string& path, const Args& args);
    // Interactive or piped read-eval loop over the Windows stdin.
    void repl();

    bool exit_requested() const { return exit_requested_; }
    int exit_status() const { return exit_status_; }

private:
    using Fn = int (Shell::*)(Args&, Io&);
    struct Builtin {
        Fn fn;
        const char* usage;
        const char* help;
    };

    std::string prompt();
    std::string get_var(const std::string& name) const;
    int run_command(Args& argv, Io& io);
    int run_external(Args& argv, Io& io);
    int run_program(const std::string& path, const Args& argv, Io& io);
    static bool runs_natively(const std::string& path);

    // builtins (shell_builtins.cpp)
    int b_help(Args&, Io&);
    int b_echo(Args&, Io&);
    int b_cat(Args&, Io&);
    int b_ls(Args&, Io&);
    int b_cd(Args&, Io&);
    int b_pwd(Args&, Io&);
    int b_mkdir(Args&, Io&);
    int b_rmdir(Args&, Io&);
    int b_rm(Args&, Io&);
    int b_touch(Args&, Io&);
    int b_cp(Args&, Io&);
    int b_mv(Args&, Io&);
    int b_ln(Args&, Io&);
    int b_readlink(Args&, Io&);
    int b_stat(Args&, Io&);
    int b_chmod(Args&, Io&);
    int b_chown(Args&, Io&);
    int b_mknod(Args&, Io&);
    int b_truncate(Args&, Io&);
    int b_mount(Args&, Io&);
    int b_chroot(Args&, Io&);
    int b_switch_root(Args&, Io&);
    int b_lsblk(Args&, Io&);
    int b_umount(Args&, Io&);
    int b_df(Args&, Io&);
    int b_free(Args&, Io&);
    int b_uptime(Args&, Io&);
    int b_uname(Args&, Io&);
    int b_hostname(Args&, Io&);
    int b_dmesg(Args&, Io&);
    int b_ps(Args&, Io&);
    int b_kill(Args&, Io&);
    int b_sync(Args&, Io&);
    int b_date(Args&, Io&);
    int b_sleep(Args&, Io&);
    int b_env(Args&, Io&);
    int b_export(Args&, Io&);
    int b_unset(Args&, Io&);
    int b_clear(Args&, Io&);
    int b_true(Args&, Io&);
    int b_false(Args&, Io&);
    int b_exit(Args&, Io&);
    int b_poweroff(Args&, Io&);
    int b_wc(Args&, Io&);
    int b_head(Args&, Io&);
    int b_tail(Args&, Io&);
    int b_grep(Args&, Io&);
    int b_hexdump(Args&, Io&);
    int b_tee(Args&, Io&);
    int b_tree(Args&, Io&);
    int b_find(Args&, Io&);
    int b_sysctl(Args&, Io&);
    int b_which(Args&, Io&);
    int b_source(Args&, Io&);
    int b_sh(Args&, Io&);
    int b_win2lx(Args&, Io&);
    int b_lx2win(Args&, Io&);
    int b_syscall(Args&, Io&);

    std::map<std::string, Builtin> builtins_;
    std::map<std::string, std::string> vars_;
    std::vector<Args> positional_;
    int script_depth_ = 0;
    bool script_return_ = false;
    int last_status_ = 0;
    bool exit_requested_ = false;
    int exit_status_ = 0;
};

// Set by the console Ctrl+C handler; long-running builtins poll it.
extern volatile bool g_interrupted;

}  // namespace ush
