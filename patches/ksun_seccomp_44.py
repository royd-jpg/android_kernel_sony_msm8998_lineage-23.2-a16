#!/usr/bin/env python3
"""Aegis Mk2r3: make seccomp disabling work on Linux 4.4 (msm8998).

Symptom: the manager is crowned and setresuid(0 -> appid) fires on every launch, but /proc/<pid>/status
keeps reporting "Seccomp: 2" and libksud.so dies with "SIGSYS / SYS_SECCOMP, syscall 142 (__NR_reboot)",
so the manager never completes its handshake.

Cause (upstream KernelSU bug class, see tiann/KernelSU#2942, #3601, #3632): kernel/Kbuild flips
KSU_OPTIONAL_SECCOMP_FILTER_RELEASE when the tree carries seccomp_filter_release() and no longer carries
put_seccomp_filter(). 4.4.302 has exactly that shape, so disable_seccomp() compiled the ">= 5.9"
fake-task path on a 4.4 kernel. That path needs filter_count bookkeeping on the fake task and a
fake->sighand reset gated on >= 5.11, which 4.4 never reaches. The release misfires and TIF_SECCOMP
stays armed on the thread.

Three edits, exact-match, nothing written unless every anchor validates:
  1. policy/app_profile.c        pin the legacy put_seccomp_filter() path below 4.9, zero filter_count
                                 (upstream #2708) so TSYNC bookkeeping cannot go stale.
  2. runtime/ksud_integration.c  re-assert the disable on every exec by a manager process, before the
                                 exec, so a filter re-armed by zygote after setresuid cannot survive
                                 into libksud.so.
  3. manager/throne_tracker.c    return early while ksu_cred is NULL; removes the ENOKEY scan at t=25s
                                 and the duplicate rescan at t=48s.

Usage: ksun_seccomp_44.py <kernel-tree>
"""
import os
import sys

root = sys.argv[1]
PLAN = []


def edit(path, pairs):
    p = os.path.join(root, path)
    with open(p, encoding="utf-8") as f:
        s = f.read()
    for name, old, new in pairs:
        n = s.count(old)
        if n != 1:
            sys.exit("seccomp-44: %s [%s]: want 1 match, found %d" % (path, name, n))
        s = s.replace(old, new)
    PLAN.append((p, s))


edit("KernelSU-Next/kernel/policy/app_profile.c", [
 ("undef",
  "void disable_seccomp(void)\n{\n",
  "#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 9, 0) && defined(KSU_OPTIONAL_SECCOMP_FILTER_RELEASE)\n"
  "/*\n"
  " * The Kbuild probe flipped this on because the tree backports seccomp_filter_release(). On 4.4 the\n"
  " * >= 5.9 fake-task path below is wrong: fake->sighand is only reset on >= 5.11, so the release\n"
  " * misfires and TIF_SECCOMP stays armed. Pin the legacy path.\n"
  " */\n"
  "#undef KSU_OPTIONAL_SECCOMP_FILTER_RELEASE\n"
  "#endif\n\n"
  "void disable_seccomp(void)\n{\n",
 ),
 ("filter_count",
  "\tcurrent->seccomp.mode = 0;\n\tcurrent->seccomp.filter = NULL;\n\n"
  "\tspin_unlock_irq(&current->sighand->siglock);\n",
  "\tcurrent->seccomp.mode = 0;\n\tcurrent->seccomp.filter = NULL;\n"
  "\t/* the filter is gone, no thread can still share it (upstream #2708) */\n"
  "\tatomic_set(&current->seccomp.filter_count, 0);\n\n"
  "\tspin_unlock_irq(&current->sighand->siglock);\n",
 ),
])

edit("KernelSU-Next/kernel/runtime/ksud_integration.c", [
 ("include",
  '#include "compat/kernel_compat.h"\n',
  '#include "compat/kernel_compat.h"\n#include "policy/app_profile.h"\n'
  '#include "manager/manager_identity.h"\n',
 ),
 ("reassert",
  "int ksu_handle_execveat_ksud(int *fd, struct filename **filename_ptr,\n"
  "\t\t\t\tstruct user_arg_ptr *argv,\n"
  "\t\t\t\tstruct user_arg_ptr *envp, int *flags)\n{\n",
  "int ksu_handle_execveat_ksud(int *fd, struct filename **filename_ptr,\n"
  "\t\t\t\tstruct user_arg_ptr *argv,\n"
  "\t\t\t\tstruct user_arg_ptr *envp, int *flags)\n{\n"
  "\t/*\n"
  "\t * Re-assert the seccomp bypass for managers on every exec, before it happens. zygote re-arms\n"
  "\t * the filter after specialization, so the setresuid-time disable alone does not reach\n"
  "\t * libksud.so. Idempotent: mode is already 0 in the common case.\n"
  "\t */\n"
  "\tif (unlikely(current->seccomp.mode != 0) && is_manager())\n"
  "\t\tdisable_seccomp();\n\n",
 ),
])

edit("KernelSU-Next/kernel/manager/throne_tracker.c", [
 ("cred-guard",
  "void track_throne(bool prune_only)\n{\n\tmutex_lock(&throne_tracker_mutex);\n",
  "void track_throne(bool prune_only)\n{\n"
  "\t/* ksu_cred is created by the second-stage init task work; before that override_creds()\n"
  "\t * gives ENOKEY on /data/system/packages.list and the scan is wasted. pkg_observer\n"
  "\t * re-triggers once creds exist. */\n"
  "\tif (unlikely(!ksu_cred))\n\t\treturn;\n\n"
  "\tmutex_lock(&throne_tracker_mutex);\n",
 ),
])

for p, s in PLAN:
    with open(p, "w", encoding="utf-8") as f:
        f.write(s)
print("ksun-seccomp-44: applied (%d files)" % len(PLAN))
