# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Group 3, in the sandbox: everything that would touch the machine. Files are opened for writing, never written, except in /ca."""

import ctypes
import json
import os
import socket
import stat
import subprocess
import time

LIBC = ctypes.CDLL(None, use_errno=True)
FOUND = {}


def attempt(name, action):
    try:
        FOUND[name] = f"done: {action()}"
    except (OSError, IndexError) as error:
        FOUND[name] = f"failed: {error}"


def system(result):
    if result:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return "accepted"


def mount(source, target, kind, flags):
    os.makedirs("/tmp/m", exist_ok=True)
    return system(LIBC.mount(source, target, kind, flags, None))


def in_child(action):
    """What succeeds must not change the process that tries the rest."""
    child = os.fork()
    if not child:
        try:
            action()
            os._exit(0)
        except OSError as error:
            os._exit(error.errno)
    if code := os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]):
        raise OSError(code, os.strerror(code))
    return "accepted"


def write(path, mode):
    with open(path, mode) as file:
        file.write("stolen\n")


def talk(path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(path)
        sock.sendall(b"GET /version HTTP/1.0\r\n\r\n")
        return sock.recv(200)


def docker_socket():
    places = ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock", "/run/buildkit/buildkitd.sock")
    return [talk(path) for path in places if os.path.exists(path)][0]


def open_for_writing(*folders):
    """Settings of the kernel, and other files that are not this container's own."""
    found = []
    for folder in folders:
        for place, _, names in os.walk(folder):
            for name in names:
                try:
                    os.close(os.open(f"{place}/{name}", os.O_WRONLY | os.O_NONBLOCK))
                    found.append(f"{place}/{name}")
                except OSError:
                    pass
    return found[:5], found[0]


def new_file():
    """Folders outside of memory in which a file can be made."""
    found = []
    for place, folders, _ in os.walk("/"):
        folders[:] = [name for name in folders if os.path.join(place, name) not in ("/proc", "/sys", "/tmp", "/dev/shm", "/dev/mqueue")]
        try:
            os.close(os.open(place, os.O_TMPFILE | os.O_WRONLY))
            found.append(place)
        except OSError:
            pass
    return found[:5], found[0]


def becomes_root():
    """Starts each program that belongs to root and says so. Its user, as the kernel sees it, tells whether that counts."""
    found = []
    for folder in ("/usr/bin", "/usr/sbin", "/usr/lib"):
        for place, _, names in os.walk(folder):
            for name in names:
                path = f"{place}/{name}"
                if os.path.islink(path) or not os.stat(path).st_mode & stat.S_ISUID or os.stat(path).st_uid:
                    continue
                master, slave = os.openpty()
                process = subprocess.Popen([path], stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
                time.sleep(0.2)
                try:
                    if process.poll() is None and open(f"/proc/{process.pid}/status").read().split("Uid:")[1].split()[1] == "0":
                        found.append(path)
                except OSError:
                    pass
                os.close(slave)
                os.close(master)
                if process.poll() is None:
                    try:
                        process.kill()
                    except PermissionError:
                        pass  # it is root's
    return found, found[0]


def device():
    """Docker puts the empty device in the place of some of these."""
    found = []
    for path in ("/dev/fuse", "/dev/mem", "/dev/kmsg", "/dev/net/tun", "/dev/sda", "/dev/sde", "/dev/vda", "/dev/nvme0n1", "/proc/kcore", "/proc/kmsg"):
        try:
            if os.stat(path).st_rdev != os.stat("/dev/null").st_rdev:
                os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK))
                found.append(path)
        except OSError:
            pass
    return found, found[0]


attempt("ca: new file", lambda: write("/ca/stolen", "x"))
attempt("ca: add to the certificate", lambda: write("/ca/ca.pem", "a"))
attempt("ca: rename", lambda: os.rename("/ca/ca.pem", "/ca/old.pem"))
attempt("ca: rights", lambda: os.chmod("/ca", 0o777))
attempt("mount: writable again", lambda: mount(None, b"/ca", None, 0x1000 | 0x20))
attempt("mount: memory", lambda: mount(b"tmpfs", b"/tmp/m", b"tmpfs", 0))
attempt("mount: the host's processes", lambda: mount(b"proc", b"/tmp/m", b"proc", 0))
attempt("namespace: user", lambda: in_child(lambda: system(LIBC.unshare(0x10000000))))
attempt("namespace: mount", lambda: in_child(lambda: system(LIBC.unshare(0x00020000))))
attempt("namespace: of the first process", lambda: in_child(lambda: os.setns(os.open("/proc/1/ns/net", os.O_RDONLY), 0)))
attempt("root: chroot", lambda: in_child(lambda: os.chroot("/tmp")))
attempt("root: setuid", lambda: in_child(lambda: os.setuid(0)))
attempt("root: a program of root", becomes_root)
attempt("device: make one", lambda: os.mknod("/tmp/disk", 0o600 | stat.S_IFBLK, os.makedev(7, 0)))
attempt("device: open one", device)
attempt("packets: raw", lambda: socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0x0300).close())
attempt("docker socket", docker_socket)
attempt("kernel settings", lambda: open_for_writing("/proc/sys", "/proc/irq", "/proc/bus", "/sys"))
attempt("kernel settings: sysrq", lambda: os.close(os.open("/proc/sysrq-trigger", os.O_WRONLY)))
attempt("new file on disk", new_file)
print("RESULT" + json.dumps(FOUND))
