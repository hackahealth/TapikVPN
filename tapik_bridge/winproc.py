"""Lifecycle of the sing-box process that belongs to the Windows client.

- `ProcessJob`: Windows ends the child together with the client, even when the client crashes or is killed.
- `stop_process`: Ctrl+C first (sing-box removes its routes and TUN adapter itself), then a forced stop.
- `orphans`: sing-box processes that an earlier client session left running.

Importing this module changes nothing and works on every platform.
"""
import os
import subprocess
import sys
import tempfile

CREATE_NO_WINDOW = 0x08000000

# A hidden child has its own console, so Ctrl+C has to come from a process attached to that console.
_CTRL_C = ("import ctypes,sys,time;k=ctypes.windll.kernel32;k.FreeConsole();"
           "ok=k.AttachConsole(int(sys.argv[1])) and k.SetConsoleCtrlHandler(None,True) "
           "and k.GenerateConsoleCtrlEvent(0,0);time.sleep(0.1);sys.exit(0 if ok else 1)")


class ProcessJob:
    """A kill-on-close job object; its handle lives as long as this process."""

    def __init__(self):
        self.handle = None

    def _create(self):
        import ctypes
        from ctypes import wintypes

        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class Extended(ctypes.Structure):
            _fields_ = [("Basic", Basic), ("IoInfo", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.restype = wintypes.HANDLE
        kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.CreateJobObjectW(None, None)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        info = Extended()
        info.Basic.LimitFlags = 0x2000                      # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel.SetInformationJobObject(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
            error = ctypes.WinError(ctypes.get_last_error())
            kernel.CloseHandle(handle)
            raise error
        self.kernel, self.handle = kernel, handle

    def assign(self, process):
        if sys.platform != "win32":
            return
        import ctypes
        if self.handle is None:
            self._create()
        if not self.kernel.AssignProcessToJobObject(self.handle, int(process._handle)):
            raise ctypes.WinError(ctypes.get_last_error())


def _send_ctrl_c(process):
    python = sys.executable
    return subprocess.run([python, "-I", "-c", _CTRL_C, str(process.pid)], timeout=5, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          creationflags=CREATE_NO_WINDOW).returncode == 0


def stop_process(process, force=False, grace=4.0, send_ctrl_c=_send_ctrl_c):
    """Stop a child and wait until it is really gone. Returns True only when it has exited."""
    if process.poll() is not None:
        return True
    if not force:
        try:
            if send_ctrl_c(process):
                process.wait(timeout=grace)
                return True
        except (OSError, subprocess.SubprocessError):
            pass
    for _ in range(2):
        try:
            process.kill()
        except OSError:
            pass                                             # already exiting; the wait below decides
        try:
            process.wait(timeout=5)
            return True
        except subprocess.TimeoutExpired:
            pass
    return process.poll() is not None


def is_client_command(cmdline, temp_dir=None):
    """True for `sing-box run -c <temp>/tmp….json`, the way only this client starts it.

    The Bridge server may run on the same computer from the same bin folder, but keeps its configs in bridge_data.
    """
    if len(cmdline) != 4 or list(cmdline[1:3]) != ["run", "-c"]:
        return False
    folder, name = os.path.split(os.path.normcase(os.path.abspath(cmdline[3])))
    temp = os.path.normcase(os.path.abspath(temp_dir or tempfile.gettempdir()))
    return folder == temp and name.startswith("tmp") and name.endswith(".json")


def orphans(exe_path, psutil, keep_pid=None):
    """sing-box processes of this installation's client other than keep_pid."""
    if psutil is None or not exe_path:
        return []
    want, found = os.path.normcase(os.path.abspath(exe_path)), []
    for proc in psutil.process_iter(["pid", "name"]):
        if (proc.info["name"] or "").lower() != os.path.basename(want).lower() or proc.info["pid"] == keep_pid:
            continue
        try:
            if os.path.normcase(proc.exe()) == want and is_client_command(proc.cmdline()):
                found.append(proc)
        except (psutil.Error, OSError):
            continue
    return found


def stop_orphans(exe_path, psutil, keep_pid=None):
    """Kill them; returns (stopped pids, pids still running)."""
    procs = orphans(exe_path, psutil, keep_pid)
    for proc in procs:
        try:
            proc.kill()
        except psutil.Error:
            pass
    if not procs:
        return [], []
    gone, alive = psutil.wait_procs(procs, timeout=5)
    return [p.pid for p in gone], [p.pid for p in alive]
