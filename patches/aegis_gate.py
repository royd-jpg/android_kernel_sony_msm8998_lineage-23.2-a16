#!/usr/bin/env python3
"""SUSFS wiring report. Per enabled option: (1) core symbol defined in fs/susfs.c (and, outside
source-only mode, present in out/fs/susfs.o); (2) a consumer exists outside the core.
Fails only for AEGIS_GATE_REQUIRED features or a missing core symbol. AEGIS_GATE_STRICT=1: all must be wired.
AEGIS_GATE_SOURCE_ONLY=1: skip the object check."""
import json, os, re, subprocess, sys

root, art = sys.argv[1], sys.argv[2]
opts = os.environ.get("SUSFS_OPTS", "").split()
source_only = os.environ.get("AEGIS_GATE_SOURCE_ONLY") == "1"
strict = os.environ.get("AEGIS_GATE_STRICT") == "1"
required = set(os.environ.get("AEGIS_GATE_REQUIRED", "try_umount").split())
PREFIX = "KSU_SUSFS_"

# feature -> (core symbols defined in fs/susfs.c, regex of a consumer elsewhere)
FEATURES = {
  "sus_path": (["susfs_add_sus_path", "susfs_is_inode_sus_path"], r"susfs_is_inode_sus_path|AS_FLAGS_SUS_PATH"),
  "sus_kstat": (["susfs_sus_kstat_spoof_generic_fillattr"], r"susfs_sus_kstat_spoof_generic_fillattr"),
  "spoof_uname": (["susfs_spoof_uname"], r"susfs_spoof_uname"),
  "spoof_cmdline_or_bootconfig": (["susfs_spoof_cmdline_or_bootconfig"], r"susfs_spoof_cmdline_or_bootconfig"),
  "open_redirect": (["susfs_open_redirect_spoof_do_sys_openat"], r"susfs_open_redirect_spoof_do_sys_openat"),
  "sus_map": (["susfs_add_sus_map"], r"susfs_\w*sus_map|AS_FLAGS_SUS_MAP"),
  "sus_mount": ([], r"susfs_alloc_non_unshare_ksu_vfsmnt|susfs_is_current_ksu_domain\(\)"),
  "try_umount": ([], r"susfs_try_umount\("),
}
SCAN = ["fs", "mm", "kernel", "security", "KernelSU-Next/kernel"]
CORE = "fs/susfs.c"


def read(rel):
    with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
        return f.read()


core_txt = read(CORE) if os.path.isfile(os.path.join(root, CORE)) else ""
if not core_txt:
    sys.exit("gate: %s missing" % CORE)

# consumer corpus: every .c under SCAN except the core itself
corpus = []
for d in SCAN:
    for dp, _, fns in os.walk(os.path.join(root, d)):
        for fn in fns:
            if fn.endswith(".c"):
                p = os.path.join(dp, fn)
                if os.path.relpath(p, root) == CORE:
                    continue
                corpus.append((os.path.relpath(p, root), open(p, encoding="utf-8", errors="replace").read()))


def consumers(rx):
    return sorted(rel for rel, t in corpus if re.search(rx, t))[:3]


nm_out = ""
if not source_only:
    o = os.path.join(root, "out", "fs", "susfs.o")
    if not os.path.isfile(o):
        sys.exit("gate: out/fs/susfs.o missing (is CONFIG_KSU_SUSFS built in?)")
    nm_out = subprocess.run(["nm", o], capture_output=True, text=True).stdout

names = []
for o in opts:
    if o.startswith(PREFIX):
        n = o[len(PREFIX):].lower()
        if n in FEATURES and n not in names:
            names.append(n)
for n in required:
    if n in FEATURES and n not in names:
        names.append(n)

rows, gate = [], True
for name in names:
    syms, rx = FEATURES[name]
    missing = [s for s in syms if not re.search(r"\b%s\s*\(" % s, core_txt)]
    if not source_only:
        missing += [s for s in syms if s not in missing and not re.search(r" [Tt] %s$" % s, nm_out, re.M)]
    users = consumers(rx)
    status = "core-missing" if missing else ("wired" if users else "core-only")
    bad = status == "core-missing" or (status != "wired" and (name in required or strict))
    rows.append({"feature": name, "status": status, "required": name in required,
                 "consumers": users, "missing": missing, "ok": not bad})
    gate = gate and not bad

mode = "source-only" if source_only else "full"
doc = {"project": os.environ.get("AEGIS_PROJECT", ""),
       "summary": {"gate": "ok" if gate else "fail", "mode": mode, "strict": strict}, "rows": rows}
with open(os.path.join(art, "hook-coverage.json"), "w") as f:
    json.dump(doc, f, indent=2)
with open(os.path.join(art, "hook-coverage.md"), "w") as f:
    f.write("mode: %s  strict: %s  required: %s\n\n| feature | status | consumers |\n|---|---|---|\n"
            % (mode, strict, ",".join(sorted(required))))
    for r in rows:
        f.write("| %s | %s | %s |\n" % (r["feature"], r["status"], ", ".join(r["consumers"]) or "-"))
for r in rows:
    print("%-28s %-13s %s%s" % (r["feature"], r["status"], ", ".join(r["consumers"]) or "-",
                               "  [REQUIRED]" if r["required"] else ""))
print("gate (%s): %s" % (mode, "ok" if gate else "FAIL"))
sys.exit(0 if gate else 1)
