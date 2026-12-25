#!/usr/bin/env python3
"""Prints, one line each, when a process forks: `time parent child`, for the parents given (all if none).
Through the kernel's process connector, as root in the first network namespace, so the forking process is
neither traced nor slowed. Runs until it is stopped."""

import os
import socket
import struct
import sys
import time

NETLINK_CONNECTOR = 11
CN_IDX_PROC = CN_VAL_PROC = 1
PROC_CN_MCAST_LISTEN = 1
NLMSG_DONE = 3
PROC_EVENT_FORK = 1


def main(parents):
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
        s.bind((os.getpid(), CN_IDX_PROC))
    except OSError as e:
        sys.exit(f'forks.py: no process connector in this kernel ({e}): programs started are not counted')
    op = struct.pack('=I', PROC_CN_MCAST_LISTEN)
    cn = struct.pack('=IIIIHH', CN_IDX_PROC, CN_VAL_PROC, 0, 0, len(op), 0) + op
    s.send(struct.pack('=IHHII', 16 + len(cn), NLMSG_DONE, 0, 0, os.getpid()) + cn)
    while True:
        data = s.recv(4096)
        now = time.time()
        # nlmsghdr (16), cn_msg (20), then proc_event: what, cpu, timestamp, and for a fork the parent's
        # pid and tgid and the child's.
        what, = struct.unpack_from('=I', data, 36)
        if what != PROC_EVENT_FORK:
            continue
        _, tgid, child, _ = struct.unpack_from('=IIII', data, 52)
        if not parents or tgid in parents:
            print(f'{now:.6f} {tgid} {child}', flush=True)


if __name__ == '__main__':
    main({int(p) for p in sys.argv[1:]})
