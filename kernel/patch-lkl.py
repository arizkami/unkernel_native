#!/usr/bin/env python3
"""unkernel patches to the LKL tree (run from the tree root).

cpu.c fair handoff: lkl_cpu_put() wakes one sleeper, but a thread that calls
straight back into the kernel (a process looping on write) used to take the
CPU again before the woken one ran, starving every other thread for seconds.
Now a woken sleeper gets the CPU first: new callers wait while a handoff is
pending.

lkl_share_task(pid, flags): makes the calling host task share (or copy) the
fd table and/or fs_struct (cwd, root, umask) of task `pid`. LKL binds one
kernel task to every host thread; the Linux ELF runtime uses this to give
the threads of one emulated process a common fd table, and a fork child a
copy of its parent's, which LKL's own host-task creation cannot express.
"""
import pathlib
import subprocess
import sys

MARK = "unkernel: lkl_share_task"
FILES = ["arch/lkl/include/uapi/asm/unistd.h", "arch/lkl/include/asm/unistd.h", "arch/lkl/kernel/syscalls.c",
         "arch/lkl/kernel/cpu.c"]

# Start from the pristine files every time, so editing this script and
# rebuilding always yields exactly these patches.
subprocess.run(["git", "checkout", "--"] + FILES, check=True)


def patch(path, anchor, text, after=True):
    p = pathlib.Path(path)
    s = p.read_text()
    if anchor not in s:
        sys.exit(f"patch-lkl: anchor not found in {path}: {anchor!r}")
    s = s.replace(anchor, anchor + text if after else text + anchor, 1)
    p.write_text(s)
    return True


changed = 0
changed += patch(
    "arch/lkl/include/uapi/asm/unistd.h",
    "#define __NR_new_thread_group_leader\t(__NR_arch_specific_syscall + 1)\n",
    f"/* {MARK} */\n#define __NR_lkl_share_task\t\t(__NR_arch_specific_syscall + 2)\n",
)
changed += patch(
    "arch/lkl/include/asm/unistd.h",
    "__SYSCALL(__NR_new_thread_group_leader, sys_new_thread_group_leader)\n",
    f"/* {MARK} */\n__SYSCALL(__NR_lkl_share_task, sys_lkl_share_task)\n",
)
changed += patch(
    "arch/lkl/kernel/syscalls.c",
    "SYSCALL_DEFINE0(new_thread_group_leader)\n",
    f"""/* {MARK} */
#include <linux/fdtable.h>
#include <linux/fs_struct.h>
#include <linux/sched/task.h>

#include <linux/tty.h>

#define LKL_SHARE_FILES	1
#define LKL_COPY_FILES	2
#define LKL_SHARE_FS	4
#define LKL_COPY_FS	8
#define LKL_JOIN_PGRP	16	/* move into pid's session, process group and controlling tty */

static int lkl_join_pgrp(struct task_struct *t)
{{
	struct pid *pids[PIDTYPE_MAX] = {{ 0 }};
	struct tty_struct *tty, *old;

	if (!thread_group_leader(current))
		return -EINVAL;
	write_lock_irq(&tasklist_lock);
	if (task_session(current) != task_session(t))
		change_pid(pids, current, PIDTYPE_SID, task_session(t));
	if (task_pgrp(current) != task_pgrp(t))
		change_pid(pids, current, PIDTYPE_PGID, task_pgrp(t));
	write_unlock_irq(&tasklist_lock);
	free_pids(pids);

	spin_lock_irq(&t->sighand->siglock);
	tty = tty_kref_get(t->signal->tty);
	spin_unlock_irq(&t->sighand->siglock);
	spin_lock_irq(&current->sighand->siglock);
	old = current->signal->tty;
	current->signal->tty = tty;
	spin_unlock_irq(&current->sighand->siglock);
	tty_kref_put(old);
	return 0;
}}

SYSCALL_DEFINE2(lkl_share_task, int, pid, unsigned int, flags)
{{
	struct task_struct *t;
	struct files_struct *files = NULL, *src_files = NULL, *oldfiles = NULL;
	struct fs_struct *fs = NULL, *src_fs = NULL, *oldfs = NULL;
	int kill;

	rcu_read_lock();
	t = find_task_by_vpid(pid);
	if (t)
		get_task_struct(t);
	rcu_read_unlock();
	if (!t)
		return -ESRCH;

	task_lock(t);
	if ((flags & (LKL_SHARE_FILES | LKL_COPY_FILES)) && t->files) {{
		src_files = t->files;
		atomic_inc(&src_files->count);
	}}
	if ((flags & (LKL_SHARE_FS | LKL_COPY_FS)) && t->fs) {{
		src_fs = t->fs;
		read_seqlock_excl(&src_fs->seq);
		src_fs->users++;
		read_sequnlock_excl(&src_fs->seq);
	}}
	task_unlock(t);
	put_task_struct(t);

	if (src_files) {{
		if (flags & LKL_COPY_FILES) {{
			files = dup_fd(src_files, NULL);
			put_files_struct(src_files);
			if (IS_ERR(files)) {{
				files = NULL;
				goto fail;
			}}
		}} else {{
			files = src_files;
		}}
	}}
	if (src_fs) {{
		if (flags & LKL_COPY_FS) {{
			fs = copy_fs_struct(src_fs);
			read_seqlock_excl(&src_fs->seq);
			kill = !--src_fs->users;
			read_sequnlock_excl(&src_fs->seq);
			if (kill)
				free_fs_struct(src_fs);
			if (!fs)
				goto fail;
		}} else {{
			fs = src_fs;
		}}
	}}

	task_lock(current);
	if (files) {{
		oldfiles = current->files;
		current->files = files;
	}}
	if (fs) {{
		oldfs = current->fs;
		current->fs = fs;
	}}
	task_unlock(current);

	if (flags & LKL_JOIN_PGRP) {{
		rcu_read_lock();
		t = find_task_by_vpid(pid);
		if (t)
			get_task_struct(t);
		rcu_read_unlock();
		if (t) {{
			lkl_join_pgrp(t);
			put_task_struct(t);
		}}
	}}

	if (oldfiles)
		put_files_struct(oldfiles);
	if (oldfs) {{
		read_seqlock_excl(&oldfs->seq);
		kill = !--oldfs->users;
		read_sequnlock_excl(&oldfs->seq);
		if (kill)
			free_fs_struct(oldfs);
	}}
	return 0;

fail:
	if (files)
		put_files_struct(files);
	return -ENOMEM;
}}

""",
    after=False,
)
changed += patch(
    "arch/lkl/kernel/syscalls.c",
    "static asmlinkage long sys_new_thread_group_leader(void);\n",
    "static asmlinkage long sys_lkl_share_task(int pid, unsigned int flags);\n",
)

CPU = "arch/lkl/kernel/cpu.c"


def replace(path, old, new):
    p = pathlib.Path(path)
    s = p.read_text()
    if old not in s:
        sys.exit(f"patch-lkl: text not found in {path}: {old!r}")
    p.write_text(s.replace(old, new, 1))
    return True


changed += patch(CPU, "\tunsigned int sleepers;\n",
                 "\t/* unkernel: woken sleepers that have not yet tried to take the CPU */\n\tunsigned int handoff;\n")
changed += replace(
    CPU,
    "\tif (cpu.owner && !lkl_ops->thread_equal(cpu.owner, self))\n\t\treturn 0;\n",
    "\tif (cpu.owner && !lkl_ops->thread_equal(cpu.owner, self)) {\n"
    "\t\tif (!n && cpu.handoff)\n\t\t\tcpu.handoff--;\n\t\treturn 0;\n\t}\n\n"
    "\tif (n && cpu.handoff && !cpu.owner)\n\t\treturn 0;\t/* a woken sleeper goes first */\n"
    "\tif (!n && cpu.handoff)\n\t\tcpu.handoff--;\n",
)
changed += patch(CPU, "\tif (cpu.sleepers) {\n\t\tcpu.sleepers--;\n", "\t\tcpu.handoff++;\n")
print(f"patch-lkl: {changed} edit(s) applied")
