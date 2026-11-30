#!/usr/bin/env python3
"""Hook-coverage gate: call site in the right function, symbol in the object, symbol in System.map.
AEGIS_GATE_SOURCE_ONLY=1 checks call sites only (usable before the build)."""
import json, os, re, subprocess, sys

root, art = sys.argv[1], sys.argv[2]
opts = os.environ.get("SUSFS_OPTS", "").split()
source_only = os.environ.get("AEGIS_GATE_SOURCE_ONLY") == "1"

FEATURES = {
  "sus_path": ([("fs/namei.c", r"^static int walk_component\(", "susfs_is_inode_sus_path("),
                ("fs/readdir.c", r"^static int filldir\(", "susfs_is_sus_path_dirent(")],
               [("fs/namei.o", "susfs_is_inode_sus_path"), ("fs/readdir.o", "susfs_is_sus_path_dirent")],
               ["susfs_is_inode_sus_path", "susfs_is_sus_path_dirent"]),
  "sus_kstat": ([("fs/stat.c", r"^void generic_fillattr\(", "susfs_sus_kstat_spoof_generic_fillattr(")],
                [("fs/stat.o", "susfs_sus_kstat_spoof_generic_fillattr")],
                ["susfs_sus_kstat_spoof_generic_fillattr"]),
  "open_redirect": ([("fs/open.c", r"^long do_sys_open\(", "susfs_open_redirect_spoof_do_sys_openat(")],
                    [("fs/open.o", "susfs_open_redirect_spoof_do_sys_openat")],
                    ["susfs_open_redirect_spoof_do_sys_openat"]),
  "spoof_uname": ([("kernel/sys.c", r"^SYSCALL_DEFINE1\(newuname,", "susfs_spoof_uname(")],
                  [("kernel/sys.o", "susfs_spoof_uname")], ["susfs_spoof_uname"]),
  "spoof_cmdline": ([("fs/proc/cmdline.c", r"^static int cmdline_proc_show\(", "susfs_spoof_cmdline_or_bootconfig(")],
                    [("fs/proc/cmdline.o", "susfs_spoof_cmdline_or_bootconfig")],
                    ["susfs_spoof_cmdline_or_bootconfig"]),
  "sus_map": ([("mm/mmap.c", r"^unsigned long mmap_region\(", "susfs_sus_map("),
               ("fs/proc/task_mmu.c", r"^static int show_map_vma\(", "susfs_sus_map_redirect_path(")],
              [("mm/mmap.o", "susfs_sus_map"), ("fs/proc/task_mmu.o", "susfs_sus_map_redirect_path")],
              ["susfs_sus_map", "susfs_sus_map_redirect_path"]),
  "sus_mount": ([("fs/namespace.c", r"^(static )?int path_umount\(", "susfs_is_sus_mount_enabled")], [], []),
  "try_umount": ([("KernelSU-Next/kernel/hook/setuid_hook.c", r"", "susfs_try_umount(")], [], ["susfs_try_umount"]),
}
ALIAS = {"spoof_cmdline_or_bootconfig": "spoof_cmdline"}
PREFIX = "KSU_SUSFS_"


def read(rel):
    with open(os.path.join(root, rel), encoding="utf-8", errors="surrogateescape") as f:
        return f.read()


def nm(rel, sym):
    p = os.path.join(root, "out", rel)
    if not os.path.isfile(p):
        return False
    out = subprocess.run(["nm", p], capture_output=True, text=True).stdout
    return re.search(r"\b%s\b" % re.escape(sym), out) is not None


symmap = ""
sp = os.path.join(root, "out", "System.map")
if not source_only and os.path.isfile(sp):
    symmap = read("out/System.map")

names = []
for o in opts:
    if o.startswith(PREFIX):
        n = o[len(PREFIX):].lower()
        n = ALIAS.get(n, n)
        if n in FEATURES and n not in names:
            names.append(n)
for n in ("sus_mount", "try_umount"):
    if n not in names:
        names.append(n)

rows, gate = [], True
for name in names:
    src, objs, syms = FEATURES[name]
    ok = True
    for rel, func, needle in src:
        if not os.path.isfile(os.path.join(root, rel)):
            ok = False; break
        t = read(rel)
        if needle not in t:
            ok = False; break
        if func:
            m = re.search(func, t, re.M)
            end = t.find("\n}\n", m.end()) if m else -1
            if not m or needle not in t[m.end():end if end > 0 else len(t)]:
                ok = False; break
    if ok and not source_only:
        for rel, sym in objs:
            if not nm(rel, sym):
                ok = False; break
    if ok and not source_only:
        for sym in syms:
            if symmap and not re.search(r"\b%s\b" % re.escape(sym), symmap):
                ok = False; break
    rows.append({"feature": name, "class": "required", "ok": ok})
    gate = gate and ok

mode = "source-only" if source_only else "full"
doc = {"project": os.environ.get("AEGIS_PROJECT", ""), "summary": {"gate": "ok" if gate else "fail", "mode": mode}, "rows": rows}
with open(os.path.join(art, "hook-coverage.json"), "w") as f:
    json.dump(doc, f, indent=2)
with open(os.path.join(art, "hook-coverage.md"), "w") as f:
    f.write("mode: %s\n\n| feature | class | result |\n|---|---|---|\n" % mode)
    for r in rows:
        f.write("| %s | %s | %s |\n" % (r["feature"], r["class"], "ok" if r["ok"] else "MISSING"))
for r in rows:
    print("%-14s %-9s %s" % (r["feature"], r["class"], "ok" if r["ok"] else "MISSING"))
print("gate (%s): %s" % (mode, "ok" if gate else "FAIL"))
sys.exit(0 if gate else 1)
