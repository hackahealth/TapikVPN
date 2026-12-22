"""Recoverable Windows firewall policy; importing this module changes no system state."""
import json
import os

KS_PREFIX = "MyVPN_KS_"
AL_PREFIX = "MyVPN_AL_"


def ps_literal(value):
    return "'" + str(value).replace("'", "''") + "'"


def checked_ps(run, script):
    result = run(["powershell", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; " + script])
    if result.returncode:
        text = (result.stderr or result.stdout or "Windows networking command failed").strip()
        raise RuntimeError(text.split("\nAt line:")[0].strip())      # without PowerShell's source excerpt
    return result.stdout or ""


class FirewallPolicy:
    """Record only policies and enabled allow rules that this app temporarily changes.

    Save before mutation so the next launch can recover after a crash. Never guess a
    permissive default policy if no snapshot exists.
    """
    def __init__(self, run, path="network_recovery.json"):
        self.run = run
        self.path = path
        self.saved = None
        self.error = None
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as f:
                    saved = json.load(f)
                if not isinstance(saved, dict) or not isinstance(saved.get("Profiles"), list):
                    raise ValueError("invalid firewall recovery data")
                for profile in saved["Profiles"]:
                    if (profile.get("Name") not in ("Domain", "Private", "Public") or
                        profile.get("Inbound") not in ("Allow", "Block", "NotConfigured") or
                        profile.get("Outbound") not in ("Allow", "Block", "NotConfigured")):
                        raise ValueError("invalid firewall recovery policy")
                self.saved = saved
            except (OSError, ValueError, TypeError, AttributeError) as error:
                self.error = f"Cannot read {path}: {error}. Original recovery file was kept."

    def capture(self):
        if self.error:
            raise RuntimeError(self.error)
        if self.saved is not None:
            return
        text = checked_ps(self.run, """
          $profiles = @(Get-NetFirewallProfile | Select-Object Name,
              @{N='Inbound';E={$_.DefaultInboundAction.ToString()}},
              @{N='Outbound';E={$_.DefaultOutboundAction.ToString()}},
              @{N='Enabled';E={$_.Enabled.ToString()}});
          $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Action Allow -Enabled True |
              Where-Object { $_.DisplayName -notlike 'MyVPN_KS_*' -and $_.DisplayName -notlike 'MyVPN_AL_*' } |
              Select-Object -ExpandProperty Name);
          @{Profiles=$profiles; AllowRules=$rules} | ConvertTo-Json -Depth 5 -Compress
        """)
        saved = json.loads(text)
        if not saved.get("Profiles"):
            raise RuntimeError("Cannot read the existing firewall policy; Kill Switch was not enabled")
        with open(self.path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(saved, f)
        os.replace(self.path + ".tmp", self.path)
        self.saved = saved

    def lock(self):
        self.capture()
        # Default block alone does not override existing application allow rules.
        rules = self.saved.get("AllowRules") or []
        if rules:
            checked_ps(self.run, "Disable-NetFirewallRule -Name @(" + ",".join(map(ps_literal, rules)) + ") | Out-Null")
        checked_ps(self.run, """
          Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultOutboundAction Block;
          $other = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Action Allow -Enabled True |
              Where-Object { $_.DisplayName -notlike 'MyVPN_KS_*' -and $_.DisplayName -notlike 'MyVPN_AL_*' });
          if ($other.Count) { throw 'Existing managed firewall allow rules prevent a strict Kill Switch' };
          if (Get-NetFirewallProfile | Where-Object { $_.DefaultOutboundAction -ne 'Block' -or $_.Enabled -ne 'True' }) {
              throw 'The outbound firewall policy could not be locked'
          }
        """)

    def restore(self):
        if self.saved is None:
            return
        for profile in self.saved["Profiles"]:
            checked_ps(self.run, "Set-NetFirewallProfile -Profile " + ps_literal(profile["Name"]) +
                       " -DefaultInboundAction " + ps_literal(profile["Inbound"]) +
                       " -DefaultOutboundAction " + ps_literal(profile["Outbound"]) +
                       (" -Enabled " + ps_literal(profile["Enabled"]) if "Enabled" in profile else ""))
        rules = self.saved.get("AllowRules") or []
        if rules:
            # A user may have deleted a rule while connected; never recreate it.
            checked_ps(self.run, "foreach ($n in @(" + ",".join(map(ps_literal, rules)) + ")) { "
                       "Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue | Enable-NetFirewallRule | Out-Null }")
        os.remove(self.path)
        self.saved = None


class ProxyState:
    """Preserve the exact registry values instead of disabling an existing user proxy."""
    def __init__(self, path="proxy_recovery.json"):
        self.saved = None
        self.path = path
        self.error = None
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as f:
                    saved = json.load(f)
                if not isinstance(saved, dict) or set(saved) != {"ProxyEnable", "ProxyServer"}:
                    raise ValueError("invalid proxy recovery data")
                for value in saved.values():
                    if value is not None and (not isinstance(value, list) or len(value) != 2 or not isinstance(value[1], int)):
                        raise ValueError("invalid proxy registry value")
                self.saved = saved
            except (OSError, ValueError, TypeError) as error:
                self.error = f"Cannot read {path}: {error}. Original recovery file was kept."

    def set(self, enable, server=""):
        if self.error:
            raise RuntimeError(self.error)
        import ctypes
        import winreg
        path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
            if enable and self.saved is None:
                self.saved = {}
                for name in ("ProxyEnable", "ProxyServer"):
                    try:
                        self.saved[name] = winreg.QueryValueEx(key, name)
                    except FileNotFoundError:
                        self.saved[name] = None
            if enable:
                with open(self.path + ".tmp", "w", encoding="utf-8") as f:
                    json.dump(self.saved, f)
                os.replace(self.path + ".tmp", self.path)
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, server)
            elif self.saved is not None:
                for name, old in self.saved.items():
                    if old is None:
                        try:
                            winreg.DeleteValue(key, name)
                        except FileNotFoundError:
                            pass
                    else:
                        value, kind = old
                        winreg.SetValueEx(key, name, 0, kind, value)
                if os.path.exists(self.path):
                    os.remove(self.path)
                self.saved = None
            else:
                return
        ctypes.windll.Wininet.InternetSetOptionW(0, 39, 0, 0)
        ctypes.windll.Wininet.InternetSetOptionW(0, 37, 0, 0)
