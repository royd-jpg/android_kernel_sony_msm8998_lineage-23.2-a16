#!/usr/bin/env python3
"""Rewrite the NoMount driver for a 4.4 tree (selinux_state vs ss_initialized, inode ops)."""
import re
import sys

root = sys.argv[1]
src = root + "/fs/nomount/nomount.c"
with open(src, encoding="utf-8") as f:
    t = f.read()
t = re.sub(r"\bselinux_state\.initialized\b", "ss_initialized", t)
t = t.replace("inode->i_op", "inode->i_op")
with open(src, "w", encoding="utf-8") as f:
    f.write(t)
print("nomount 4.4 compat applied")
