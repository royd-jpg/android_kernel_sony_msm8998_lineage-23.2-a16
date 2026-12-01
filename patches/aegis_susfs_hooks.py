#!/usr/bin/env python3
"""Aegis Mk2r3: add the kernel-side call site for every SUSFS feature."""
import os, re, sys

root = sys.argv[1]
TEXT = {}
NEW = {}

def get(rel):
    if rel not in TEXT:
        p = os.path.join(root, rel)
        if not os.path.isfile(p):
            sys.exit("missing file: %s" % rel)
        with open(p, encoding="utf-8", errors="surrogateescape") as f:
            TEXT[rel] = f.read()
    return TEXT[rel]

def put(rel, txt):
    NEW[rel] = txt

def hint(rel, needle):
    tok = [t for t in re.split(r"[^A-Za-z0-9_]+", needle) if len(t) > 3]
    if tok:
        os.system("grep -n -- %s %s | head -n 8" % (tok[0], os.path.join(root, rel)))

def die(rel, needle, why):
    print("::error::%s: %s (anchor: %r)" % (rel, why, needle), file=sys.stderr)
    hint(rel, needle)
    sys.exit(1)

def once_line(rel, needle, block, after=False, label=""):
    txt = get(rel)
    hits = [i for i, ln in enumerate(txt.split("\n")) if needle in ln]
    if len(hits) != 1:
        die(rel, needle, "%s: line matched %d times" % (label, len(hits)))
    lines = txt.split("\n")
    at = hits[0] + 1 if after else hits[0]
    lines[at:at] = block.split("\n")
    put(rel, "\n".join(lines))

def once_re(rel, pattern, repl, label=""):
    txt = get(rel)
    new, n = re.subn(pattern, repl, txt, count=0, flags=re.M | re.S)
    if n != 1:
        die(rel, pattern, "%s: regex matched %d times" % (label, n))
    put(rel, new)

def inc(rel, *lines):
    txt = get(rel)
    m = re.search(r"^#include [^\n]*\n", txt, re.M)
    if not m:
        die(rel, "#include", "no #include line to insert after")
    ins = "".join(l + "\n" for l in lines)
    put(rel, txt[:m.end()] + ins + txt[m.end():])

def check_in(rel, func_re, needle, label=""):
    txt = NEW.get(rel, get(rel))
    m = re.search(func_re, txt, re.M)
    if not m:
        sys.exit("::error::%s: %s: function %r not found after patching" % (rel, label, func_re))
    end = txt.find("\n}\n", m.end())
    if end < 0:
        end = len(txt)
    if needle not in txt[m.end():end]:
        sys.exit("::error::%s: %s: hook did not land inside %r" % (rel, label, func_re))

SUSFS_H = "#include <linux/susfs.h>"

sc = get("fs/susfs.c")
_missing = [s for s in ("sus_path_list", "sus_map_list", "susfs_spin_lock") if s not in sc]
if _missing:
    print("::error::fs/susfs.c lacks: %s (SUSFS core differs from what the helpers assume)" % ", ".join(_missing), file=sys.stderr)
    print("---- list heads / locks / sus_* structs actually defined in fs/susfs.c ----", file=sys.stderr)
    for _ln in sc.split("\n"):
        if re.search(r"LIST_HEAD|struct list_head|spinlock_t|DEFINE_SPINLOCK|^struct sus_|_list\b|\bsus_map|\bsus_path", _ln):
            print("  " + _ln.rstrip(), file=sys.stderr)
    sys.exit(1)

if "->path->dentry" in sc:
    P, RET = "node->path->dentry", "node->path"
elif re.search(r"struct path path;", sc):
    P, RET = "node->path.dentry", "&node->path"
else:
    sys.exit("::error::fs/susfs.c: cannot tell how struct sus_path stores its path")

HELPERS = """
/* ---- Aegis Mk2r3: helpers for the VFS call sites below ------------------------------- */
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
bool susfs_is_sus_path_dirent(unsigned long ino, const char *name, int namlen)
{
	struct sus_path *node;
	bool ret = false;

	if (!name || namlen <= 0)
		return false;
	spin_lock(&susfs_spin_lock);
	list_for_each_entry(node, &sus_path_list, list) {
		struct dentry *d = %(P)s;
		if (!d || !d->d_inode || d->d_inode->i_ino != ino)
			continue;
		if (d->d_name.len == (u32)namlen && !memcmp(d->d_name.name, name, namlen)) {
			ret = true;
			break;
		}
	}
	spin_unlock(&susfs_spin_lock);
	return ret;
}
#endif

#ifdef CONFIG_KSU_SUSFS_SUS_MAP
struct path *susfs_sus_map_redirect_path(struct file *file)
{
	struct sus_map *node;

	if (!file || !file->f_path.dentry || !file->f_path.dentry->d_inode)
		return NULL;
	spin_lock(&susfs_spin_lock);
	list_for_each_entry(node, &sus_map_list, list) {
		struct dentry *d = %(P)s;
		if (d && d->d_inode && d->d_inode == file->f_path.dentry->d_inode) {
			spin_unlock(&susfs_spin_lock);
			return %(RET)s;
		}
	}
	spin_unlock(&susfs_spin_lock);
	return NULL;
}
#endif
""" % {"P": P, "RET": RET}

put("fs/susfs.c", sc + HELPERS)

hdr = get("include/linux/susfs.h")
put("include/linux/susfs.h", hdr + """
/* ---- Aegis Mk2r3: VFS hook helpers ---------------------------------------------------- */
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
bool susfs_is_sus_path_dirent(unsigned long ino, const char *name, int namlen);
#endif
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
struct path *susfs_sus_map_redirect_path(struct file *file);
#endif
""")

inc("fs/namei.c", SUSFS_H)
once_line("fs/namei.c", "dentry = __d_lookup_rcu(parent, &nd->last, &seq);",
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tif (dentry && unlikely(susfs_is_inode_sus_path(dentry->d_inode)) &&\n\t    unlikely(nd->flags & LOOKUP_RCU))\n\t\treturn -ECHILD;\n#endif", after=True, label="sus_path lookup_fast")
once_line("fs/namei.c", "if (unlikely(d_is_negative(path.dentry))) {",
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tif (unlikely(susfs_is_inode_sus_path(d_inode(path.dentry->d_parent)))) {\n\t\tpath_to_nameidata(&path, nd);\n\t\treturn -ENOENT;\n\t}\n#endif", label="sus_path walk_component")

inc("fs/readdir.c", SUSFS_H)
once_line("fs/readdir.c", "offsetof(struct linux_dirent, d_name) + namlen + 2,",
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tif (unlikely(susfs_is_sus_path_dirent(ino, name, namlen)))\n\t\treturn 0;\n#endif", label="sus_path filldir")
once_line("fs/readdir.c", "offsetof(struct linux_dirent64, d_name) + namlen + 1,",
    "#ifdef CONFIG_KSU_SUSFS_SUS_PATH\n\tif (unlikely(susfs_is_sus_path_dirent(ino, name, namlen)))\n\t\treturn 0;\n#endif", label="sus_path filldir64")

inc("fs/stat.c", SUSFS_H)
once_line("fs/stat.c", "stat->blocks = inode->i_blocks;",
    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n\tif (unlikely(susfs_sus_kstat_spoof_generic_fillattr(inode, stat)))\n\t\treturn;\n#endif", label="sus_kstat generic_fillattr")

inc("fs/open.c", SUSFS_H)
once_line("fs/open.c", "tmp = getname(filename);",
    "#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT\n\tsusfs_open_redirect_spoof_do_sys_openat(&tmp, &flags);\n#endif", after=True, label="open_redirect do_sys_open")

inc("kernel/sys.c", SUSFS_H)
once_re("kernel/sys.c", r"^SYSCALL_DEFINE1\(newuname,.*?\n\}\n",
    "SYSCALL_DEFINE1(newuname, struct new_utsname __user *, name)\n{\n\tstruct new_utsname tmp;\n\n\tdown_read(&uts_sem);\n\tmemcpy(&tmp, utsname(), sizeof(tmp));\n\tup_read(&uts_sem);\n#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME\n\tsusfs_spoof_uname(&tmp);\n#endif\n\tif (copy_to_user(name, &tmp, sizeof(tmp)))\n\t\treturn -EFAULT;\n\treturn 0;\n}\n", label="spoof_uname newuname")

inc("fs/proc/cmdline.c", SUSFS_H)
once_re("fs/proc/cmdline.c", r"^static int cmdline_proc_show\(.*?\n\}\n",
    "static int cmdline_proc_show(struct seq_file *m, void *v)\n{\n#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG\n\tchar *spoofed = susfs_spoof_cmdline_or_bootconfig();\n\n\tif (spoofed) {\n\t\tseq_puts(m, spoofed);\n\t\tseq_putc(m, '\\n');\n\t\treturn 0;\n\t}\n#endif\n\tseq_printf(m, \"%s\\n\", saved_command_line);\n\treturn 0;\n}\n", label="spoof_cmdline cmdline_proc_show")

inc("mm/mmap.c", SUSFS_H, "#ifndef AS_FLAGS_SUS_MAP", "#define AS_FLAGS_SUS_MAP 0x40000000", "#endif")
once_line("mm/mmap.c", "find_vma_prev(mm, addr, &prev);",
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n\tif (unlikely(susfs_sus_map(file, addr, len)))\n\t\tvm_flags |= AS_FLAGS_SUS_MAP;\n#endif", after=True, label="sus_map mmap_region")

inc("fs/proc/task_mmu.c", SUSFS_H, "#ifndef AS_FLAGS_SUS_MAP", "#define AS_FLAGS_SUS_MAP 0x40000000", "#endif")
once_line("fs/proc/task_mmu.c", "show_vma_header_prefix(m,",
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n\tif (vma->vm_flags & AS_FLAGS_SUS_MAP) {\n\t\tstruct path *rp = susfs_sus_map_redirect_path(vma->vm_file);\n\t\tif (rp) {\n\t\t\tdev = rp->dentry->d_inode->i_sb->s_dev;\n\t\t\tino = rp->dentry->d_inode->i_ino;\n\t\t}\n\t}\n#endif", label="sus_map dev/ino")
once_line("fs/proc/task_mmu.c", "seq_file_path(m, file,",
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n\tif (vma->vm_flags & AS_FLAGS_SUS_MAP) {\n\t\tstruct path *rp = susfs_sus_map_redirect_path(vma->vm_file);\n\t\tif (rp)\n\t\t\tseq_path(m, rp, \"\\n\");\n\t\telse\n\t\t\tseq_file_path(m, file, \"\\n\");\n\t} else\n#endif", label="sus_map name")

check_in("fs/namei.c", r"^static int lookup_fast\(", "susfs_is_inode_sus_path(", "sus_path lookup_fast")
check_in("fs/namei.c", r"^static int walk_component\(", "susfs_is_inode_sus_path(", "sus_path walk_component")
check_in("fs/readdir.c", r"^static int filldir\(", "susfs_is_sus_path_dirent(", "sus_path filldir")
check_in("fs/stat.c", r"^void generic_fillattr\(", "susfs_sus_kstat_spoof_generic_fillattr(", "sus_kstat")
check_in("fs/open.c", r"^long do_sys_open\(", "susfs_open_redirect_spoof_do_sys_openat(", "open_redirect")
check_in("kernel/sys.c", r"^SYSCALL_DEFINE1\(newuname,", "susfs_spoof_uname(", "spoof_uname")
check_in("fs/proc/cmdline.c", r"^static int cmdline_proc_show\(", "susfs_spoof_cmdline_or_bootconfig(", "spoof_cmdline")
check_in("mm/mmap.c", r"^unsigned long mmap_region\(", "susfs_sus_map(", "sus_map mmap_region")
check_in("fs/proc/task_mmu.c", r"^static int show_map_vma\(", "susfs_sus_map_redirect_path(", "sus_map report")

for rel, func, must in (
        ("kernel/sys.c", r"^SYSCALL_DEFINE1\(newuname,", "copy_to_user(name, &tmp, sizeof(tmp))"),
        ("fs/proc/cmdline.c", r"^static int cmdline_proc_show\(", "saved_command_line")):
    txt = NEW[rel]
    m = re.search(func, txt, re.M)
    end = txt.find("\n}\n", m.end())
    if end < 0 or must not in txt[m.end():end]:
        sys.exit("::error::%s: %s: replacement lost real behaviour (%s)" % (rel, func, must))

for rel, txt in NEW.items():
    with open(os.path.join(root, rel), "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(txt)
for rel in NEW:
    if "susfs" not in get(rel) and rel != "fs/susfs.c":
        sys.exit("::error::%s: rewrite dropped the hook text" % rel)
print("hook sites installed in %d files" % len(NEW))
