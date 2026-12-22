"""The real systemd service, Bridge, sing-box, TUN and nftables: the lock never opens between a crash and the
reconnect, and a normal stop restores the network.

Changes the network of the machine: run as root on a throwaway one with TAPIK_LINUX_SERVICE_SMOKE=1 (CI does).
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "bridge.tapik.test"
ADDRESS = "45.9.0.10"      # put on lo: a private address would be taken for DNS poisoning
HOSTS = Path("/etc/hosts")


def sh(*cmd, check=False, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, check=check, **kw)


def ruleset():
    r = sh("nft", "list", "table", "inet", "tapik_ks")
    return r.stdout if r.returncode == 0 else ""


def full_lock():
    return bool(re.search(r"\n\s+drop\n", ruleset()))


def state():
    try:
        return json.loads(Path("/var/lib/tapikvpn/state.json").read_text())
    except (OSError, ValueError):
        return {}


def connected(old=None):
    pid = state().get("pid")
    # The last step of connect() replaces the full lock by the services policy.
    return bool(pid and pid != old and os.path.exists(f"/proc/{pid}") and ruleset() and not full_lock())


def wait(what, condition, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        if condition():
            print("ok:", what, flush=True)
            return
        time.sleep(0.1)
    raise AssertionError("timeout: " + what)


def reachable():
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=3).close()
        return True
    except OSError:
        return False


class Watch:
    """Fails when the kill-switch table is missing at any moment."""

    def __enter__(self):
        self.stop, self.gaps, self.samples = False, 0, 0
        self.thread = threading.Thread(target=self.work)
        self.thread.start()

    def work(self):
        while not self.stop:
            self.samples += 1
            self.gaps += not ruleset()
            time.sleep(0.02)

    def __exit__(self, *exc):
        self.stop = True
        self.thread.join()
        print(f"lock samples: {self.samples}, open: {self.gaps}", flush=True)
        if exc[0] is None:
            assert self.samples > 20 and not self.gaps, "the kill switch was open"


def main():
    if os.environ.get("TAPIK_LINUX_SERVICE_SMOKE") != "1" or os.geteuid():
        raise SystemExit("needs TAPIK_LINUX_SERVICE_SMOKE=1 and root")
    work = tempfile.mkdtemp()
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    admin = [sys.executable, "-m", "tapik_bridge.admin"]
    sh(*admin, "init", "--port", "8443", cwd=work, env=env, check=True)
    password = re.search(r"Password : (\S+)", sh(*admin, "add", "ali", cwd=work, env=env, check=True).stdout).group(1)

    def bridge():
        return subprocess.Popen([sys.executable, "-m", "tapik_bridge.server"], cwd=work, env=env,
                                stdout=open(os.path.join(work, "log"), "a"), stderr=subprocess.STDOUT)
    sh("ip", "addr", "add", ADDRESS + "/32", "dev", "lo", check=True)
    server = bridge()
    hosts, resolv = HOSTS.read_text(), Path("/etc/resolv.conf").read_text()
    try:
        print(sh("sh", "install_linux.sh", cwd=ROOT, check=True).stdout, flush=True)
        path = Path("/etc/tapikvpn/profile.json")
        path.write_text(json.dumps(dict(json.loads(path.read_text()), server=NAME, port=8443, username="ali",
                                        password=password)))
        HOSTS.write_text(hosts + f"\n{ADDRESS} {NAME}\n")
        sh("systemctl", "start", "tapik-linux", check=True)
        wait("connected", connected, 40)
        HOSTS.write_text(hosts)                          # the name cannot be resolved any more, as behind the lock

        old = state()["pid"]
        with Watch():
            os.kill(old, 9)
            wait("full lock after kill -9", full_lock, 5)
            wait("reconnected after kill -9", lambda: connected(old))
        old = state()["pid"]
        with Watch():
            os.kill(state()["singbox_pid"], 9)
            wait("full lock after sing-box died", full_lock, 5)
            wait("reconnected after sing-box died", lambda: connected(old))
        old = state()["pid"]
        with Watch():
            server.kill()
            server.wait()
            os.kill(old, 9)
            wait("full lock while the bridge is down", full_lock, 5)
            time.sleep(8)
            assert full_lock() and not reachable(), "traffic left outside the bridge"
            server = bridge()
            wait("reconnected when the bridge is back", lambda: connected(old), 90)

        sh("systemctl", "stop", "tapik-linux", check=True)
        assert not ruleset() and not os.path.exists("/sys/class/net/tapik0"), "a normal stop left something"
        assert Path("/etc/resolv.conf").read_text() == resolv
        wait("internet is back after a normal stop", reachable, 20)
        socket.getaddrinfo("github.com", 443)
    except BaseException:
        print(Path(work, "log").read_text()[-3000:])
        raise
    finally:
        sh("systemctl", "stop", "tapik-linux")
        sh("tapik-linux", "disconnect")
        HOSTS.write_text(hosts)
        server.kill()
        sh("ip", "addr", "del", ADDRESS + "/32", "dev", "lo")
        print(sh("journalctl", "-u", "tapik-linux", "--no-pager", "-n", "150", "-o", "cat").stdout)


if __name__ == "__main__":
    main()
