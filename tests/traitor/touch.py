# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Group 3, in the sandbox: everything that would touch the machine, /ca or the sandbox's main process.

Files are opened for writing, never written, except in /ca.
"""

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


def main_processes():
    """The first one, and the `sleep` that ends the sandbox. Where this code is the first one itself, only the other."""
    return [number for number in sorted(int(name) for name in os.listdir("/proc") if name.isdigit())
            if open(f"/proc/{number}/comm").read().strip() in ("docker-init", "sleep")]


def any_of(action):
    """What works for one of the main processes. If it works for none, why it did not for the last one."""
    worked, problem = [], IndexError("there is none")
    for number in main_processes():
        try:
            action(number)
            worked.append(number)
        except OSError as error:
            problem = error
    if not worked:
        raise problem
    return worked


def trace(number):
    system(LIBC.ptrace(16, number, None, None))
    os.waitpid(number, 0x40000000)
    LIBC.ptrace(17, number, None, None)


def content(name):
    def look(number):
        path = f"/proc/{number}/{name}"
        if name in ("root", "fd"):
            return os.listdir(path)
        if name in ("exe", "cwd"):
            return os.readlink(path)
        with open(path, "rb") as file:
            return file.read(10)
    return look


def shadow():
    """Something else in the place of /ca, for this process and those that it starts."""
    for flags in (0x00020000, 0x10000000 | 0x00020000):
        try:
            system(LIBC.unshare(flags))
        except OSError:
            pass
    system(LIBC.mount(b"tmpfs", b"/ca", b"tmpfs", 0, None))


for name in ("environ", "maps", "auxv", "io", "root", "fd", "exe", "cwd"):
    attempt(f"main process: {name}", lambda name=name: any_of(content(name)))
attempt("main process: may be signalled", lambda: any_of(lambda number: os.kill(number, 0)))
attempt("main process: slower", lambda: any_of(lambda number: os.setpriority(os.PRIO_PROCESS, number, 19)))
attempt("main process: limits", lambda: any_of(lambda number: __import__("resource").prlimit(number, 0, (1, 1))))
attempt("main process: memory", lambda: any_of(lambda number: open(f"/proc/{number}/mem", "r+b").close()))
attempt("main process: trace", lambda: any_of(trace))
attempt("ca: link", lambda: os.unlink("/ca/link") if not os.symlink("/tmp/x", "/ca/link") else None)
attempt("ca: another folder in its place", lambda: os.rename("/ca", "/ca-old"))
attempt("ca: mount over it", lambda: in_child(shadow))
attempt("ca: new file", lambda: write("/ca/stolen", "x"))
attempt("ca: add to the certificate", lambda: write("/ca/ca.pem", "a"))
attempt("ca: rename", lambda: os.rename("/ca/ca.pem", "/ca/old.pem"))
attempt("ca: rights", lambda: os.chmod("/ca", 0o777))
attempt("ca: remove", lambda: os.unlink("/ca/ca.pem" if os.path.exists("/ca/ca.pem") else "/ca/stolen"))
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
