"""Keep route and read-only ioctl evidence without persisting wireless payloads."""

import re
import sys


# strace -f can prefix a PID and -yy annotates the descriptor before its comma.
PREFIX = rb"^(?:\d+ +|\[pid +\d+\] +)?"
ROUTE = re.compile(PREFIX + rb"(?:bind|sendto|recvmsg)\(\d+<NETLINK:\[ROUTE:\d+\]>,")
SOCKET = re.compile(
    PREFIX + rb"socket\((?:AF_NETLINK, [A-Z_|]+, NETLINK_(?:ROUTE|GENERIC)|"
    rb"AF_INET, [A-Z_|]+, (?:0|IPPROTO_IP))\) += .+\n$"
)
IOCTL = re.compile(
    PREFIX + rb"ioctl\(\d+(?:<[^>\n]+>)?, "
    rb"(?:SIOCETHTOOL|0x8946|SIOCGIFINDEX|SIOCGIFNAME)(?:,|\))"
)
EXIT = re.compile(PREFIX + rb"\+\+\+ exited with \d+ \+\+\+\n$")


def filter_records(source, destination):
    limit = 1024 * 1024
    while line := source.readline(limit + 1):
        if len(line) > limit or not line.endswith(b"\n"):
            raise ValueError("oversized or incomplete trace record")
        if b"IFLA_WIRELESS" in line or b"<unfinished ...>" in line:
            continue
        if ROUTE.match(line) or IOCTL.match(line) or SOCKET.match(line) or EXIT.match(line):
            destination.write(line)


if __name__ == "__main__":
    filter_records(sys.stdin.buffer, sys.stdout.buffer)
