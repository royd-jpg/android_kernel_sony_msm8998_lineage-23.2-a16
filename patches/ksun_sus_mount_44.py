#!/usr/bin/env python3
"""Port the CONFIG_KSU_SUSFS_SUS_MOUNT hunks from faryx/android_kernel_sony_msm8998
(a9b98d40) fs/namespace.c into this tree's fs/namespace.c.

Every anchor below is a context line from `diff -u ours/fs/namespace.c faryx/fs/namespace.c`
-- by definition of unified diff, an unprefixed context line is byte-identical in both files,
so these anchors are confirmed present in THIS tree without needing to see it directly.

Deliberately NOT ported (not SUSFS, base-kernel drift between the two trees):
  - removal of vfs_submount() / EXPORT_SYMBOL_GPL(vfs_submount)
  - removal of .owner = mntns_owner from mntns_operations / mntns_owner()
  - MS_SUBMOUNT flag removal, FS_USERNS_MOUNT check addition

Deliberately SKIPPED (SUSFS, but not safely portable):
  - mnt_alloc_group_id() restructuring: control-flow rewrite (goto bypass_orig_flow) that
    references DEFAULT_KSU_MNT_GROUP_ID, a symbol never confirmed to exist in this SUSFS
    core. Only affects mount-group bookkeeping for ksu-unshared mounts, not the fake-mnt_id
    hiding path, which IS ported below.

Usage: ksun_sus_mount_44.py <kernel-tree>
"""
import sys

root = sys.argv[1]
path = root + "/fs/namespace.c"
with open(path, encoding="utf-8") as f:
    s = f.read()


def apply(s, label, old, new):
    n = s.count(old)
    if n != 1:
        sys.exit("sus_mount-44 [%s]: want 1 match, found %d" % (label, n))
    return s.replace(old, new)


# 1. includes
s = apply(s, "include",
    '#include <linux/task_work.h>\n#include "pnode.h"\n#include "internal.h"\n',
    '#include <linux/task_work.h>\n'
    '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n#include <linux/susfs_def.h>\n'
    '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
    '#include "pnode.h"\n#include "internal.h"\n',
)

# 2. externs + CL_COPY_MNT_NS
s = apply(s, "externs",
    '#include "internal.h"\n\n/* Maximum number of mounts in a mount namespace */',
    '#include "internal.h"\n\n'
    '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
    'extern bool susfs_is_current_ksu_domain(void);\n'
    'extern struct static_key_true susfs_is_sdcard_android_data_not_decrypted;\n\n'
    '#define CL_COPY_MNT_NS BIT(25) /* used by copy_mnt_ns() */\n\n'
    '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\n'
    '/* Maximum number of mounts in a mount namespace */',
)

# 3. mnt_free_id: skip freeing a fake ksu-unshared mnt_id (it was never ida-allocated)
s = apply(s, "mnt_free_id",
    'static void mnt_free_id(struct mount *mnt)\n{\n\tint id = mnt->mnt_id;\n\n\tspin_lock(&mnt_id_lock);',
    'static void mnt_free_id(struct mount *mnt)\n{\n\tint id = mnt->mnt_id;\n\n'
    '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
    '\tif (mnt->mnt.mnt_flags & VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT)\n\t\treturn;\n\n'
    '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\n'
    '\tspin_lock(&mnt_id_lock);',
)

# 4. two fake-mnt_id allocators, inserted right after drop_mountpoint(), before alloc_vfsmnt()
_ALLOC_HELPERS = '''
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
/* A copy of alloc_vfsmnt() but allocates the fake mnt_id for mounts
 * that are unshared by ksu process
 */
static struct mount *susfs_alloc_unshare_ksu_vfsmnt(const char *name, int old_mnt_id)
{
\tstruct mount *mnt = kmem_cache_zalloc(mnt_cache, GFP_KERNEL);

\tif (mnt) {
\t\tmnt->mnt_id = old_mnt_id;

\t\tif (name) {
\t\t\tmnt->mnt_devname = kstrdup_const(name,
\t\t\t\t\t\t\t\t\t\t\t GFP_KERNEL_ACCOUNT);
\t\t\tif (!mnt->mnt_devname)
\t\t\t\tgoto out_free_cache;
\t\t}

#ifdef CONFIG_SMP
\t\tmnt->mnt_pcp = alloc_percpu(struct mnt_pcp);
\t\tif (!mnt->mnt_pcp)
\t\t\tgoto out_free_devname;

\t\tthis_cpu_add(mnt->mnt_pcp->mnt_count, 1);
#else
\t\tmnt->mnt_count = 1;
\t\tmnt->mnt_writers = 0;
#endif

\t\tINIT_HLIST_NODE(&mnt->mnt_hash);
\t\tINIT_LIST_HEAD(&mnt->mnt_child);
\t\tINIT_LIST_HEAD(&mnt->mnt_mounts);
\t\tINIT_LIST_HEAD(&mnt->mnt_list);
\t\tINIT_LIST_HEAD(&mnt->mnt_expire);
\t\tINIT_LIST_HEAD(&mnt->mnt_share);
\t\tINIT_LIST_HEAD(&mnt->mnt_slave_list);
\t\tINIT_LIST_HEAD(&mnt->mnt_slave);
\t\tINIT_HLIST_NODE(&mnt->mnt_mp_list);
\t\tINIT_LIST_HEAD(&mnt->mnt_umounting);
\t\tinit_fs_pin(&mnt->mnt_umount, drop_mountpoint);
\t}
\treturn mnt;

#ifdef CONFIG_SMP
out_free_devname:
\tkfree_const(mnt->mnt_devname);
#endif
out_free_cache:
\tkmem_cache_free(mnt_cache, mnt);
\treturn NULL;
}
/* A copy of alloc_vfsmnt() but allocates the fake mnt_id for mount
 * that is mounted or single cloned by ksu process
 */
static struct mount *susfs_alloc_non_unshare_ksu_vfsmnt(const char *name)
{
\tstruct mount *mnt = kmem_cache_zalloc(mnt_cache, GFP_KERNEL);
\tint res;

\tif (mnt) {
\t\tres = ida_simple_get(&mnt_id_ida, DEFAULT_KSU_MNT_ID, 0, GFP_KERNEL);
\t\tif (res < 0)
\t\t\tgoto out_free_cache;

\t\tmnt->mnt_id = res;

\t\tif (name) {
\t\t\tmnt->mnt_devname = kstrdup_const(name,
\t\t\t\t\t\t\t\t\t\t\t GFP_KERNEL_ACCOUNT);
\t\t\tif (!mnt->mnt_devname)
\t\t\t\tgoto out_free_id;
\t\t}

#ifdef CONFIG_SMP
\t\tmnt->mnt_pcp = alloc_percpu(struct mnt_pcp);
\t\tif (!mnt->mnt_pcp)
\t\t\tgoto out_free_devname;

\t\tthis_cpu_add(mnt->mnt_pcp->mnt_count, 1);
#else
\t\tmnt->mnt_count = 1;
\t\tmnt->mnt_writers = 0;
#endif

\t\tINIT_HLIST_NODE(&mnt->mnt_hash);
\t\tINIT_LIST_HEAD(&mnt->mnt_child);
\t\tINIT_LIST_HEAD(&mnt->mnt_mounts);
\t\tINIT_LIST_HEAD(&mnt->mnt_list);
\t\tINIT_LIST_HEAD(&mnt->mnt_expire);
\t\tINIT_LIST_HEAD(&mnt->mnt_share);
\t\tINIT_LIST_HEAD(&mnt->mnt_slave_list);
\t\tINIT_LIST_HEAD(&mnt->mnt_slave);
\t\tINIT_HLIST_NODE(&mnt->mnt_mp_list);
\t\tINIT_LIST_HEAD(&mnt->mnt_umounting);
\t\tinit_fs_pin(&mnt->mnt_umount, drop_mountpoint);
\t}
\treturn mnt;

#ifdef CONFIG_SMP
out_free_devname:
\tkfree_const(mnt->mnt_devname);
#endif
out_free_id:
\tmnt_free_id(mnt);
out_free_cache:
\tkmem_cache_free(mnt_cache, mnt);
\treturn NULL;
}
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT

'''
s = apply(s, "alloc-helpers",
    '\tdput(m->mnt_ex_mountpoint);\n\tpin_remove(p);\n\tmntput(&m->mnt);\n}\n\n'
    'static struct mount *alloc_vfsmnt(const char *name)',
    '\tdput(m->mnt_ex_mountpoint);\n\tpin_remove(p);\n\tmntput(&m->mnt);\n}\n'
    + _ALLOC_HELPERS +
    'static struct mount *alloc_vfsmnt(const char *name)',
)

# 5. vfs_kern_mount-side alloc: fake-mount early when /sdcard/Android isn't decrypted yet
s = apply(s, "vfs-kern-mount-branch",
    '\tif (!type)\n\t\treturn ERR_PTR(-ENODEV);\n\n\tmnt = alloc_vfsmnt(name);\n'
    '\tif (!mnt)\n\t\treturn ERR_PTR(-ENOMEM);',
    '\tif (!type)\n\t\treturn ERR_PTR(-ENODEV);\n\n'
    '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
    '\t// - We will just stop checking for ksu process if /sdcard/Android is accessible,\n'
    '\t//   for the sake of performance\n'
    '\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted)) {\n'
    '\t\tif (susfs_is_current_ksu_domain()) {\n'
    '\t\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(name ?:"none");\n'
    '\t\t\tgoto bypass_orig_flow;\n\t\t}\n\t}\n#endif\n\n'
    '\tmnt = alloc_vfsmnt(name);\n\n'
    '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
    'bypass_orig_flow:\n#endif\n'
    '\tif (!mnt)\n\t\treturn ERR_PTR(-ENOMEM);',
)

# 6. clone_mnt: fake-mnt_id path for ksu-domain / already-faked parents
s = apply(s, "clone-mnt-alloc",
    '\tstruct mount *mnt;\n\tint err;\n\n\tmnt = alloc_vfsmnt(old->mnt_devname);\n'
    '\tif (!mnt)\n\t\treturn ERR_PTR(-ENOMEM);',
    '\tstruct mount *mnt;\n\tint err;\n\n'
    '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
    '\tbool is_mnt_ksu_unshared = false;\n\n'
    '\t// - We will just stop checking for ksu process if /sdcard/Android is accessible,\n'
    '\t//   for the sake of performance\n'
    '\tif (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted)) {\n'
    '\t// - If /sdcard/Android is still not accessible, we keep checking for mounts\n'
    '\t//   mounted by ksu process\n'
    '\t\tif (susfs_is_current_ksu_domain()) {\n'
    '\t\t\t// - If it is unsharing, we re-use the old->mnt_id assign it for mnt->mnt_id directly\n'
    '\t\t\t//   without going thru ida, but we need to set a bit VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT\n'
    '\t\t\t//   on mnt->mnt.mnt_flags below, otherwise we find no other ways to identify if this\n'
    '\t\t\t//   mnt->mnt_id is assigned without ida when it is being freed in mnt_free_id().\n'
    '\t\t\tif (flag & CL_COPY_MNT_NS) {\n'
    '\t\t\t\tmnt = susfs_alloc_unshare_ksu_vfsmnt(old->mnt_devname, old->mnt_id);\n'
    '\t\t\t\tis_mnt_ksu_unshared = true;\n\t\t\t\tgoto bypass_orig_flow;\n\t\t\t}\n'
    '\t\t\t// else we just go assign fake mnt_id starting with DEFAULT_KSU_MNT_ID\n'
    '\t\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(old->mnt_devname);\n'
    '\t\t\tgoto bypass_orig_flow;\n\t\t}\n\t}\n'
    '\t// - We keep checking all processes and if old->mnt_id >= DEFAULT_KSU_MNT_ID,\n'
    '\t//   go assign fake mnt_id starting with DEFAULT_KSU_MNT_ID\n'
    '\tif (old->mnt_id >= DEFAULT_KSU_MNT_ID) {\n'
    '\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt(old->mnt_devname);\n'
    '\t\tgoto bypass_orig_flow;\n\t}\n#endif\n'
    '\tmnt = alloc_vfsmnt(old->mnt_devname);\n'
    '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\nbypass_orig_flow:\n#endif\n'
    '\tif (!mnt)\n\t\treturn ERR_PTR(-ENOMEM);',
)

# 7. clone_mnt: mark the cloned mount unshared once flags are copied
s = apply(s, "clone-mnt-flag",
    '\tmnt->mnt.mnt_flags = old->mnt.mnt_flags;\n'
    '\tmnt->mnt.mnt_flags &= ~(MNT_WRITE_HOLD|MNT_MARKED|MNT_INTERNAL);\n'
    '\t/* Don\'t allow unprivileged users to change mount flags */',
    '\tmnt->mnt.mnt_flags = old->mnt.mnt_flags;\n'
    '\tmnt->mnt.mnt_flags &= ~(MNT_WRITE_HOLD|MNT_MARKED|MNT_INTERNAL);\n\n'
    '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
    '\tif (unlikely(is_mnt_ksu_unshared))\n'
    '\t\tmnt->mnt.mnt_flags |= VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT;\n\n'
    '#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\n'
    '\t/* Don\'t allow unprivileged users to change mount flags */',
)

# 8. copy_mnt_ns: tag the copy so clone_mnt() takes the ksu-unshare branch above
s = apply(s, "copy-mnt-ns-flag",
    '\tif (user_ns != ns->user_ns)\n\t\tcopy_flags |= CL_SHARED_TO_SLAVE | CL_UNPRIVILEGED;\n'
    '\tnew = copy_tree(old, old->mnt.mnt_root, copy_flags);',
    '\tif (user_ns != ns->user_ns)\n\t\tcopy_flags |= CL_SHARED_TO_SLAVE | CL_UNPRIVILEGED;\n'
    '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\tcopy_flags |= CL_COPY_MNT_NS;\n#endif\n'
    '\tnew = copy_tree(old, old->mnt.mnt_root, copy_flags);',
)

# 9. two helpers other SUSFS call sites use to find the "real" mount behind a faked one.
# Appended at EOF rather than anchored after mntns_operations, because that struct's
# trailing fields differ between the two trees (ours may or may not have .owner) and no
# anchor there is confirmed common; placement doesn't matter, these are standalone.
_TAIL = '''
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
/* - To retrieve the non sus mnt_id from mount */
int susfs_get_non_sus_mnt_id_from_mnt(struct mount *orig_mnt) {
\tstruct mount *mnt = orig_mnt;
\tint mnt_id;

\tif (mnt->mnt_id < DEFAULT_KSU_MNT_ID)
\t\treturn mnt->mnt_id;

\tlock_mount_hash();
\tfor (; mnt && mnt->mnt_parent && mnt != mnt->mnt_parent && mnt->mnt_id >= DEFAULT_KSU_MNT_ID; mnt = mnt->mnt_parent) { }
\tmnt_id = mnt->mnt_id;
\tunlock_mount_hash();
\treturn mnt_id;
}

/* - To retrieve the non sus vfsmount from vfsmount, takes a reference on &mnt->mnt and mnt->mnt.mnt_root */
struct vfsmount *susfs_get_non_sus_vfsmnt_from_vfsmnt(struct vfsmount *vfsmnt) {
\tstruct mount *mnt = real_mount(vfsmnt);

\tif (mnt->mnt_id < DEFAULT_KSU_MNT_ID) {
\t\tmntget(&mnt->mnt);
\t\tdget(mnt->mnt.mnt_root);
\t\treturn &mnt->mnt;
\t}

\tlock_mount_hash();
\tfor (; mnt && mnt->mnt_parent && mnt != mnt->mnt_parent && mnt->mnt_id >= DEFAULT_KSU_MNT_ID; mnt = mnt->mnt_parent) { }
\tmntget(&mnt->mnt);
\tif (!mnt->mnt.mnt_root || IS_ERR(mnt->mnt.mnt_root)) {
\t\tmntput(&mnt->mnt);
\t\tunlock_mount_hash();
\t\treturn vfsmnt;
\t}
\tdget(mnt->mnt.mnt_root);
\tunlock_mount_hash();
\treturn &mnt->mnt;
}
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
'''
s = s.rstrip("\n") + "\n" + _TAIL

with open(path, "w", encoding="utf-8") as f:
    f.write(s)
print("sus_mount-44: applied to fs/namespace.c (mnt_alloc_group_id intentionally not ported)")
