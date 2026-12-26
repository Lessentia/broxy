#!/usr/bin/env python3
"""Userspace x86_64 Linux ptrace tracer for verifying actual fsync/fdatasync syscalls.

Traces only freshly spawned direct child processes owned by this process via
`PTRACE_TRACEME` + `PTRACE_SYSCALL` (standard `ptrace_scope=1` behavior, zero root,
zero foreign processes). Records every `fsync(2)` and `fdatasync(2)` call with its
fd target path, file type (`reg`/`dir`), `(st_dev, st_ino)` identity, and kernel return code.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import signal
import stat
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

PTRACE_TRACEME = 0
PTRACE_GETREGS = 12
PTRACE_SYSCALL = 24
PTRACE_SETOPTIONS = 0x4200

PTRACE_O_TRACESYSGOOD = 0x00000001
PTRACE_O_TRACEFORK = 0x00000002
PTRACE_O_TRACEVFORK = 0x00000004
PTRACE_O_TRACECLONE = 0x00000008
PTRACE_O_EXITKILL = 0x00100000

SYS_FSYNC_X86_64 = 74
SYS_FDATASYNC_X86_64 = 75


class _UserRegsX86_64(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_ulonglong)
        for name in (
            "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8",
            "rax", "rcx", "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags",
            "rsp", "ss", "fs_base", "gs_base", "ds", "es", "fs", "gs",
        )
    ]


@dataclass(frozen=True)
class SyncEvent:
    pid: int
    syscall: str
    fd: int
    kind: str
    dev_ino: tuple[int, int] | None
    path: str | None
    ret: int


@dataclass(frozen=True)
class TraceResult:
    returncode: int | None
    timed_out: bool
    stdout: str
    stderr: str
    events: tuple[SyncEvent, ...]
    tracer_error: str | None = None

    def synced_reg_inodes(self) -> set[tuple[int, int]]:
        """Regular files accept successful fsync(2) or fdatasync(2)."""
        return {
            ev.dev_ino
            for ev in self.events
            if ev.syscall in ("fsync", "fdatasync")
            and ev.ret == 0
            and ev.kind == "reg"
            and ev.dev_ino is not None
        }

    def synced_dir_inodes(self) -> set[tuple[int, int]]:
        """Directories require a successful fsync(2) (fdatasync is insufficient for dir entries)."""
        return {
            ev.dev_ino
            for ev in self.events
            if ev.syscall == "fsync"
            and ev.ret == 0
            and ev.kind == "dir"
            and ev.dev_ino is not None
        }


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def inode_of(path: Path) -> tuple[int, int]:
    st = os.stat(path)
    return (st.st_dev, st.st_ino)


def _inspect_fd(pid: int, fd: int) -> tuple[str, tuple[int, int] | None, str | None]:
    fd_path = f"/proc/{pid}/fd/{fd}"
    try:
        target = os.readlink(fd_path)
    except OSError:
        target = None
    try:
        st = os.stat(fd_path)
        if stat.S_ISDIR(st.st_mode):
            kind = "dir"
        elif stat.S_ISREG(st.st_mode):
            kind = "reg"
        else:
            kind = "other"
        return kind, (st.st_dev, st.st_ino), target
    except OSError:
        return "unknown", None, target


def _kill_and_reap_traced(known_pids: set[int]) -> None:
    """Terminates and reaps ONLY live, unreaped tracees tracked in `known_pids`."""
    for child_pid in list(known_pids):
        try:
            os.kill(child_pid, signal.SIGKILL)
        except OSError:
            pass
    for _ in range(64):
        if not known_pids:
            break
        try:
            wpid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            known_pids.clear()
            break
        if wpid == 0:
            time.sleep(0.01)
            continue
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            known_pids.discard(wpid)


def trace_fsync_command(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    tmp_dir: Path,
    timeout_s: float = 30.0,
) -> TraceResult:
    """Spawns `argv` in a new session under ptrace and records all fsync/fdatasync syscalls."""
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        return TraceResult(
            returncode=None,
            timed_out=False,
            stdout="",
            stderr="",
            events=(),
            tracer_error=f"unsupported platform for x86_64 ptrace: {platform.system()}/{platform.machine()}",
        )
    if not argv:
        return TraceResult(
            returncode=None,
            timed_out=False,
            stdout="",
            stderr="",
            events=(),
            tracer_error="empty command",
        )

    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long

    out_f = tempfile.NamedTemporaryFile(dir=tmp_dir, prefix="ptrace-out-", delete=False)
    err_f = tempfile.NamedTemporaryFile(dir=tmp_dir, prefix="ptrace-err-", delete=False)
    out_path = Path(out_f.name)
    err_path = Path(err_f.name)
    out_fd = out_f.fileno()
    err_fd = err_f.fileno()

    events: list[SyncEvent] = []
    exit_code: int | None = None
    timed_out = False
    tracer_error: str | None = None
    known_pids: set[int] = set()
    pid = -1

    try:
        pid = os.fork()
        if pid == 0:
            try:
                os.setsid()
                devnull = os.open(os.devnull, os.O_RDONLY)
                os.dup2(devnull, 0)
                os.dup2(out_fd, 1)
                os.dup2(err_fd, 2)
                if devnull > 2:
                    os.close(devnull)
                os.close(out_fd)
                os.close(err_fd)
                os.chdir(cwd)
                if libc.ptrace(PTRACE_TRACEME, 0, None, None) != 0:
                    os._exit(125)
                os.kill(os.getpid(), signal.SIGSTOP)
                os.execvpe(argv[0], list(argv), dict(env))
            except BaseException:
                os._exit(127)

        out_f.close()
        err_f.close()

        in_syscall: dict[int, bool] = {}
        pending: dict[int, tuple[str, int, str, tuple[int, int] | None, str | None]] = {}
        known_pids.add(pid)
        opts_set = False
        deadline = time.monotonic() + timeout_s

        while True:
            if time.monotonic() > deadline:
                timed_out = True
                _kill_and_reap_traced(known_pids)
                break
            try:
                wpid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                known_pids.clear()
                break
            if wpid == 0:
                time.sleep(0.002)
                continue
            if os.WIFEXITED(status):
                if wpid == pid:
                    exit_code = os.WEXITSTATUS(status)
                in_syscall.pop(wpid, None)
                pending.pop(wpid, None)
                known_pids.discard(wpid)
                continue
            if os.WIFSIGNALED(status):
                if wpid == pid:
                    exit_code = -os.WTERMSIG(status)
                in_syscall.pop(wpid, None)
                pending.pop(wpid, None)
                known_pids.discard(wpid)
                continue
            if not os.WIFSTOPPED(status):
                continue

            sig = os.WSTOPSIG(status)
            if not opts_set and wpid == pid and sig == signal.SIGSTOP:
                opts = (
                    PTRACE_O_TRACESYSGOOD
                    | PTRACE_O_TRACEFORK
                    | PTRACE_O_TRACEVFORK
                    | PTRACE_O_TRACECLONE
                    | PTRACE_O_EXITKILL
                )
                if libc.ptrace(PTRACE_SETOPTIONS, wpid, None, ctypes.c_void_p(opts)) != 0:
                    err_no = ctypes.get_errno()
                    tracer_error = f"PTRACE_SETOPTIONS failed errno={err_no}"
                    _kill_and_reap_traced(known_pids)
                    break
                opts_set = True
                libc.ptrace(PTRACE_SYSCALL, wpid, None, None)
                continue

            if wpid not in known_pids and sig == signal.SIGSTOP:
                known_pids.add(wpid)
                in_syscall[wpid] = False
                libc.ptrace(PTRACE_SYSCALL, wpid, None, None)
                continue

            if sig == (signal.SIGTRAP | 0x80):
                regs = _UserRegsX86_64()
                if libc.ptrace(PTRACE_GETREGS, wpid, None, ctypes.byref(regs)) == 0:
                    entering = not in_syscall.get(wpid, False)
                    in_syscall[wpid] = entering
                    sc = regs.orig_rax
                    if entering and sc in (SYS_FSYNC_X86_64, SYS_FDATASYNC_X86_64):
                        fd = ctypes.c_longlong(regs.rdi).value
                        kind, dev_ino, target = _inspect_fd(wpid, fd)
                        sc_name = "fsync" if sc == SYS_FSYNC_X86_64 else "fdatasync"
                        pending[wpid] = (sc_name, fd, kind, dev_ino, target)
                    elif not entering and wpid in pending:
                        sc_name, fd, kind, dev_ino, target = pending.pop(wpid)
                        ret = ctypes.c_longlong(regs.rax).value
                        events.append(
                            SyncEvent(
                                pid=wpid,
                                syscall=sc_name,
                                fd=fd,
                                kind=kind,
                                dev_ino=dev_ino,
                                path=target,
                                ret=ret,
                            )
                        )
                rc = libc.ptrace(PTRACE_SYSCALL, wpid, None, None)
                if rc != 0 and ctypes.get_errno() != errno.ESRCH:
                    tracer_error = f"PTRACE_SYSCALL failed errno={ctypes.get_errno()}"
            elif sig == signal.SIGTRAP:
                libc.ptrace(PTRACE_SYSCALL, wpid, None, None)
            else:
                libc.ptrace(PTRACE_SYSCALL, wpid, None, ctypes.c_void_p(sig))

        stdout = out_path.read_text(encoding="utf-8", errors="replace")
        stderr = err_path.read_text(encoding="utf-8", errors="replace")
        return TraceResult(
            returncode=exit_code,
            timed_out=timed_out,
            stdout=stdout,
            stderr=stderr,
            events=tuple(events),
            tracer_error=tracer_error,
        )
    finally:
        if known_pids:
            _kill_and_reap_traced(known_pids)
        for p in (out_path, err_path):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
