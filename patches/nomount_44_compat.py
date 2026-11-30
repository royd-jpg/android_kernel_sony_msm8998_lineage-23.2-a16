#!/usr/bin/env python3
"""NoMount -> 4.4 tree compat. Only rewrites what the tree actually needs; reports counts; fails loudly."""
import os
import re
import sys

root = sys.argv[1]
src = os.path.join(root, "fs/nomount/nomount.c")
with open(src, encoding="utf-8") as f:
    t = f.read()


def tree_has(rel, pat):
    p = os.path.join(root, rel)
    if not os.path.isfile(p):
        return False
    with open(p, encoding="utf-8", errors="replace") as f:
        return re.search(pat, f.read()) is not None


has_state = tree_has("security/selinux/include/security.h", r"\bstruct selinux_state\b")
n = 0
if not has_state:
    t, n = re.subn(r"\bselinux_state\.initialized\b", "ss_initialized", t)
    if re.search(r"\bselinux_state\b", t):
        sys.exit("nomount-compat: tree has no struct selinux_state but nomount.c still references it")

with open(src, "w", encoding="utf-8") as f:
    f.write(t)
print("nomount-compat: tree_has_selinux_state=%s, ss_initialized rewrites=%d" % (has_state, n))
