<#
    TapikVPN Windows setup.
    Checks what the client or the bridge server needs and installs whatever is missing:
      client : Python (with tkinter), customtkinter, sing-box; Tor / OpenVPN when a profile uses them
      server : Python, cryptography, Windows Firewall rule for the bridge
    Every download is checked (SHA-256 or Authenticode signature) before it is used.
    run.bat and bridge_server.bat call this script automatically; the client also calls it
    with -Only <component> when a runtime is missing at connect time.
#>
[CmdletBinding()]
param(
    [ValidateSet('client', 'server')]
    [string]$Role = 'client',
    # python, packages, singbox, tor, openvpn, firewall (comma-separated or repeated)
    [string[]]$Only = @(),
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BinDir = Join-Path $AppDir 'bin'
$CacheDir = Join-Path $AppDir 'setup_cache'
$LogFile = Join-Path $AppDir 'setup.log'
$PythonFile = Join-Path $AppDir '.tapik_python'

$PythonVersion = '3.12.10'
$SingBoxVersion = '1.12.25'   # client configs use the sing-box 1.12 format
$SingBoxSha256 = @{
    'amd64' = '492df6eb97c4c749d45350d792ecece71278d83c4979149ba6a142765b8fc1d4'
    'arm64' = '5c722c7e3ff23fbb0f09a49dce10726b3e4f39e4bc4bf17d2826fbb6b990ef7a'
    '386'   = 'ae6972f9c9d4d4f718ee714d594748daff030c69d65a1c27ef29bcca150ce427'
}
$OpenVpnVersion = '2.6.15-I001'
$TorFallbackVersion = '16.0.4'
$FirewallRule = 'TapikBridge'

$Only = @($Only | ForEach-Object { $_ -split '[,; ]' } | Where-Object { $_ } | ForEach-Object { $_.ToLower() })

function Write-Log([string]$Message, [string]$Level = 'INFO') {
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
    $color = @{ 'INFO' = 'Gray'; 'OK' = 'Green'; 'WARN' = 'Yellow'; 'ERROR' = 'Red' }[$Level]
    Write-Host $line -ForegroundColor $color
    try { Add-Content -Path $LogFile -Value $line -Encoding UTF8 } catch {}
}

function Get-Arch {
    $a = $env:PROCESSOR_ARCHITEW6432
    if (-not $a) { $a = $env:PROCESSOR_ARCHITECTURE }
    switch ($a) {
        'ARM64' { return 'arm64' }
        'x86' { return 'x86' }
        default { return 'amd64' }
    }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-Dir([string]$Path) {
    if (-not (Test-Path $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
}

function Get-Download([string]$Url, [string]$Dest) {
    New-Dir (Split-Path -Parent $Dest)
    for ($i = 1; $i -le 3; $i++) {
        try {
            Write-Log "Downloading $Url"
            Invoke-WebRequest -Uri $Url -OutFile $Dest -UseBasicParsing -TimeoutSec 900
            if ((Test-Path $Dest) -and (Get-Item $Dest).Length -gt 0) { return }
        } catch {
            Write-Log ("Download failed ({0}/3): {1}" -f $i, $_.Exception.Message) 'WARN'
            Start-Sleep -Seconds (3 * $i)
        }
    }
    throw "Could not download $Url"
}

function Assert-Sha256([string]$Path, [string]$Expected) {
    $hash = (Get-FileHash -Algorithm SHA256 -Path $Path).Hash
    if ($hash -ne $Expected) {
        Remove-Item $Path -Force -ErrorAction SilentlyContinue
        throw "SHA-256 mismatch for $(Split-Path -Leaf $Path) (got $hash)"
    }
}

function Assert-Signed([string]$Path, [string]$Publisher) {
    $sig = Get-AuthenticodeSignature -FilePath $Path
    if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate -or $sig.SignerCertificate.Subject -notlike "*$Publisher*") {
        Remove-Item $Path -Force -ErrorAction SilentlyContinue
        throw "$(Split-Path -Leaf $Path) is not validly signed by $Publisher"
    }
}

function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    # Native stderr must not turn into terminating errors.
    $ErrorActionPreference = 'Continue'
    $out = & $Exe @Arguments 2>$null
    return [pscustomobject]@{ Code = $LASTEXITCODE; Out = @($out) }
}

function Update-SessionPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = (@($machine, $user) | Where-Object { $_ }) -join ';'
}

# ----------------------------------------------------------------------------- Python

function Test-Python([object[]]$Command) {
    $exe = [string]$Command[0]
    if (-not $exe -or $exe -like '*\WindowsApps\*') { return $null }   # Microsoft Store alias stub
    if ($exe -like '*\*' -and -not (Test-Path $exe)) { return $null }
    $rest = @()
    if ($Command.Count -gt 1) { $rest = @($Command[1..($Command.Count - 1)]) }
    # tkinter: the client window and the bridge server panel both use it
    $code = 'import sys; assert sys.version_info >= (3, 10); import tkinter; print(sys.executable)'
    try {
        $r = Invoke-Native $exe ($rest + @('-c', $code))
        if ($r.Code -eq 0 -and $r.Out.Count -gt 0) {
            $path = ([string]$r.Out[-1]).Trim()
            # A path with non-ASCII characters cannot be passed safely to the .bat launchers.
            if ($path -match '[^\x20-\x7E]') { return $null }
            if ($path -and (Test-Path $path)) { return $path }
        }
    } catch {}
    return $null
}

function Find-Python {
    $candidates = New-Object System.Collections.ArrayList
    if (Test-Path $PythonFile) {
        $saved = (Get-Content -Path $PythonFile -TotalCount 1)
        if ($saved) { [void]$candidates.Add(@($saved.Trim())) }
    }
    $launcher = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($launcher) { [void]$candidates.Add(@($launcher.Source, '-3')) }
    foreach ($c in @(Get-Command python.exe -All -ErrorAction SilentlyContinue)) { [void]$candidates.Add(@($c.Source)) }
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, (Join-Path $env:LOCALAPPDATA 'Programs\Python'))) {
        if ($root -and (Test-Path $root)) {
            Get-ChildItem -Path $root -Directory -Filter 'Python3*' -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending |
                ForEach-Object { [void]$candidates.Add(@((Join-Path $_.FullName 'python.exe'))) }
        }
    }
    foreach ($c in $candidates) {
        $found = Test-Python $c
        if ($found) { return $found }
    }
    return $null
}

function Install-Python {
    $arch = Get-Arch
    $suffix = @{ 'amd64' = '-amd64.exe'; 'arm64' = '-arm64.exe'; 'x86' = '.exe' }[$arch]
    $file = "python-$PythonVersion$suffix"
    $dest = Join-Path $CacheDir $file
    try {
        Get-Download "https://www.python.org/ftp/python/$PythonVersion/$file" $dest
        Assert-Signed $dest 'Python Software Foundation'
        Write-Log "Installing Python $PythonVersion ($arch), please wait..."
        $scope = if (Test-Admin) { 'InstallAllUsers=1' } else { 'InstallAllUsers=0' }
        $p = Start-Process -FilePath $dest -Wait -PassThru -ArgumentList @(
            '/quiet', $scope, 'PrependPath=1', 'Include_tcltk=1', 'Include_pip=1',
            'Include_launcher=1', 'Include_test=0', 'Include_doc=0')
        if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "installer exit code $($p.ExitCode)" }
    } catch {
        Write-Log "python.org installer failed: $($_.Exception.Message)" 'WARN'
        $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
        if (-not $winget) { throw 'Python could not be installed (no winget either).' }
        Write-Log 'Trying winget...'
        $r = Invoke-Native $winget.Source @('install', '-e', '--id', 'Python.Python.3.12', '--silent',
            '--accept-package-agreements', '--accept-source-agreements')
        if ($r.Code -ne 0) { throw "winget could not install Python (exit $($r.Code))." }
    }
    Update-SessionPath
}

function Install-PythonComponent {
    $python = Find-Python
    if ($python) {
        Write-Log "Python OK: $python" 'OK'
    } else {
        Write-Log 'Python 3.10+ (with tkinter) not found.' 'WARN'
        Install-Python
        $python = Find-Python
        if (-not $python) { throw 'Python was installed but cannot be found. Restart Windows and run again.' }
        Write-Log "Python installed: $python" 'OK'
    }
    Set-Content -Path $PythonFile -Value $python -Encoding ASCII
    return $python
}

# ----------------------------------------------------------------------------- pip packages

function Test-Module([string]$Python, [string]$Module) {
    return (Invoke-Native $Python @('-c', "import $Module")).Code -eq 0
}

function Install-Packages([string]$Python) {
    # optional: tray icon (pystray, PIL) and per-adapter traffic counters (psutil)
    if ($Role -eq 'client') {
        $modules = @('customtkinter')
        $optional = @('pystray', 'PIL', 'psutil')
        $pipArgs = @('-r', (Join-Path $AppDir 'requirements.txt'))
    } else {
        $modules = @('cryptography')
        $optional = @('pystray', 'PIL')
        $pipArgs = @('cryptography', 'pystray', 'Pillow')
    }
    $missing = @(($modules + $optional) | Where-Object { -not (Test-Module $Python $_) })
    if ($missing.Count -eq 0) {
        Write-Log ("Python packages OK: {0}" -f (($modules + $optional) -join ', ')) 'OK'
        return
    }
    Write-Log ("Installing Python packages: {0}" -f ($missing -join ', '))
    if ((Invoke-Native $Python @('-m', 'pip', '--version')).Code -ne 0) {
        Write-Log 'pip missing; running ensurepip'
        [void](Invoke-Native $Python @('-m', 'ensurepip', '--upgrade'))
    }
    $r = Invoke-Native $Python (@('-m', 'pip', 'install', '--disable-pip-version-check', '--upgrade') + $pipArgs)
    $r.Out | Where-Object { $_ } | Select-Object -Last 3 | ForEach-Object { Write-Log "pip: $_" }
    $optMissing = @($optional | Where-Object { -not (Test-Module $Python $_) })
    if ($optMissing.Count -gt 0) {
        Write-Log ("Optional packages missing (no tray icon / traffic counter): {0}" -f ($optMissing -join ', ')) 'WARN'
    }
    $still = @($modules | Where-Object { -not (Test-Module $Python $_) })
    if ($still.Count -gt 0) {
        if ($Role -eq 'server' -and (Get-Command openssl.exe -ErrorAction SilentlyContinue)) {
            Write-Log 'cryptography not installed; openssl.exe will be used for the TLS certificate.' 'WARN'
            return
        }
        throw ("Could not install: {0}. Check the internet connection." -f ($still -join ', '))
    }
    Write-Log 'Python packages installed.' 'OK'
}

# ----------------------------------------------------------------------------- sing-box

function Install-SingBox {
    $exe = Join-Path $BinDir 'sing-box.exe'
    if (Test-Path $exe) {
        $r = Invoke-Native $exe @('version')
        $line = if ($r.Out.Count -gt 0) { [string]$r.Out[0] } else { '' }
        if ($line -match 'version (\d+)\.(\d+)\.') {
            if ([int]$Matches[1] -eq 1 -and [int]$Matches[2] -eq 12) {
                Write-Log "sing-box OK: $($line.Trim())" 'OK'
                return
            }
        }
        Write-Log "bin\sing-box.exe ($($line.Trim())) is not a 1.12.x build; replacing it (old file kept as sing-box.exe.bak)." 'WARN'
        Move-Item -Path $exe -Destination "$exe.bak" -Force
    }
    $arch = @{ 'amd64' = 'amd64'; 'arm64' = 'arm64'; 'x86' = '386' }[(Get-Arch)]
    $name = "sing-box-$SingBoxVersion-windows-$arch"
    $zip = Join-Path $CacheDir "$name.zip"
    Get-Download "https://github.com/SagerNet/sing-box/releases/download/v$SingBoxVersion/$name.zip" $zip
    Assert-Sha256 $zip $SingBoxSha256[$arch]
    $tmp = Join-Path $CacheDir $name
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    Expand-Archive -Path $zip -DestinationPath $CacheDir -Force
    New-Dir $BinDir
    Get-ChildItem -Path $tmp -File | Where-Object { $_.Extension -in @('.exe', '.dll') } |
        ForEach-Object { Copy-Item $_.FullName -Destination $BinDir -Force }
    Copy-Item (Join-Path $tmp 'LICENSE') (Join-Path $BinDir 'sing-box.LICENSE') -Force -ErrorAction SilentlyContinue
    Remove-Item $tmp -Recurse -Force
    if (-not (Test-Path $exe)) { throw 'sing-box.exe missing after extraction.' }
    Write-Log "sing-box $SingBoxVersion installed in bin\" 'OK'
}

# ----------------------------------------------------------------------------- Tor

function Install-Tor {
    $tor = Join-Path $BinDir 'tor.exe'
    $lyrebird = Join-Path $BinDir 'lyrebird.exe'
    if ((Test-Path $tor) -and (Test-Path $lyrebird)) {
        Write-Log 'Tor OK (bin\tor.exe, bin\lyrebird.exe)' 'OK'
        return
    }
    $plat = if ((Get-Arch) -eq 'x86') { 'i686' } else { 'x86_64' }
    $version = $TorFallbackVersion
    try {
        $info = Invoke-RestMethod -Uri "https://aus1.torproject.org/torbrowser/update_3/release/download-windows-$plat.json" -UseBasicParsing -TimeoutSec 60
        if ($info.version) { $version = [string]$info.version }
    } catch {
        Write-Log "Could not read the latest Tor version; using $version" 'WARN'
    }
    $name = "tor-expert-bundle-windows-$plat-$version.tar.gz"
    $archive = Join-Path $CacheDir $name
    $sums = Join-Path $CacheDir "tor-$version-sha256sums.txt"
    $ok = $false
    foreach ($base in @("https://dist.torproject.org/torbrowser/$version", "https://archive.torproject.org/tor-package-archive/torbrowser/$version")) {
        try {
            Get-Download "$base/sha256sums-signed-build.txt" $sums
            Get-Download "$base/$name" $archive
            $ok = $true
            break
        } catch {
            Write-Log $_.Exception.Message 'WARN'
        }
    }
    if (-not $ok) { throw 'Could not download the Tor Expert Bundle.' }
    $line = Get-Content -Path $sums | Where-Object { $_ -match ('\s' + [regex]::Escape($name) + '$') } | Select-Object -First 1
    if (-not $line) { throw "No checksum published for $name" }
    Assert-Sha256 $archive (($line -split '\s+')[0])

    $tar = Join-Path $env:SystemRoot 'System32\tar.exe'
    if (-not (Test-Path $tar)) { throw 'tar.exe not found (Windows 10 1803 or newer is required).' }
    $tmp = Join-Path $CacheDir "tor-$version"
    if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
    New-Dir $tmp
    $r = Invoke-Native $tar @('-xzf', $archive, '-C', $tmp)
    if ($r.Code -ne 0) { throw "Could not extract $name" }
    New-Dir $BinDir
    foreach ($dir in @('tor', 'tor\pluggable_transports')) {
        $src = Join-Path $tmp $dir
        if (Test-Path $src) {
            Get-ChildItem -Path $src -File | ForEach-Object { Copy-Item $_.FullName -Destination $BinDir -Force }
        }
    }
    $torData = Join-Path $BinDir 'Tor'
    New-Dir $torData
    Get-ChildItem -Path (Join-Path $tmp 'data') -File -ErrorAction SilentlyContinue |
        ForEach-Object { Copy-Item $_.FullName -Destination $torData -Force }
    Remove-Item $tmp -Recurse -Force
    if (-not (Test-Path $tor)) { throw 'tor.exe missing after extraction.' }
    Write-Log "Tor Expert Bundle $version installed in bin\" 'OK'
}

# ----------------------------------------------------------------------------- OpenVPN

function Find-OpenVpn {
    foreach ($p in @((Join-Path $BinDir 'openvpn.exe'),
                     (Join-Path $env:ProgramFiles 'OpenVPN\bin\openvpn.exe'),
                     (Join-Path ${env:ProgramFiles(x86)} 'OpenVPN\bin\openvpn.exe'))) {
        if ($p -and (Test-Path $p)) { return $p }
    }
    return $null
}

function Install-OpenVpn {
    $found = Find-OpenVpn
    if ($found) {
        Write-Log "OpenVPN OK: $found" 'OK'
        return
    }
    if (-not (Test-Admin)) { throw 'Installing OpenVPN needs administrator rights.' }
    $arch = Get-Arch
    $file = "OpenVPN-$OpenVpnVersion-$arch.msi"
    $msi = Join-Path $CacheDir $file
    try {
        Get-Download "https://swupdate.openvpn.net/community/releases/$file" $msi
        Assert-Signed $msi 'OpenVPN'
        Write-Log "Installing OpenVPN $OpenVpnVersion, please wait..."
        $p = Start-Process -FilePath 'msiexec.exe' -Wait -PassThru -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart')
        if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { throw "msiexec exit code $($p.ExitCode)" }
    } catch {
        Write-Log "OpenVPN MSI failed: $($_.Exception.Message)" 'WARN'
        $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
        if (-not $winget) { throw 'OpenVPN could not be installed (no winget either).' }
        $r = Invoke-Native $winget.Source @('install', '-e', '--id', 'OpenVPNTechnologies.OpenVPN', '--silent',
            '--accept-package-agreements', '--accept-source-agreements')
        if ($r.Code -ne 0) { throw "winget could not install OpenVPN (exit $($r.Code))." }
    }
    if (-not (Find-OpenVpn)) { throw 'openvpn.exe not found after installation.' }
    Write-Log 'OpenVPN installed.' 'OK'
}

# ----------------------------------------------------------------------------- Firewall (server)

function Set-BridgeFirewall([string]$Python) {
    if (-not (Test-Admin)) {
        Write-Log 'Not running as administrator; Windows Firewall rule not changed.' 'WARN'
        return
    }
    $netsh = Join-Path $env:SystemRoot 'System32\netsh.exe'
    [void](Invoke-Native $netsh @('advfirewall', 'firewall', 'delete', 'rule', "name=$FirewallRule"))
    # Program rule: every port the bridge listens on (including ports added later) is reachable.
    $r = Invoke-Native $netsh @('advfirewall', 'firewall', 'add', 'rule', "name=$FirewallRule", 'dir=in',
        'action=allow', 'protocol=TCP', "program=$Python", 'enable=yes', 'profile=any')
    if ($r.Code -ne 0) { throw 'Could not add the Windows Firewall rule.' }
    # UDP for SOCKS5 UDP ASSOCIATE clients
    [void](Invoke-Native $netsh @('advfirewall', 'firewall', 'delete', 'rule', "name=$FirewallRule UDP"))
    [void](Invoke-Native $netsh @('advfirewall', 'firewall', 'add', 'rule', "name=$FirewallRule UDP", 'dir=in',
        'action=allow', 'protocol=UDP', "program=$Python", 'enable=yes', 'profile=any'))
    Write-Log "Windows Firewall: inbound TCP and UDP allowed for $Python" 'OK'
    # WireGuard server of the bridge: the UDP port is opened by sing-box.exe
    $singbox = Join-Path $BinDir 'sing-box.exe'
    [void](Invoke-Native $netsh @('advfirewall', 'firewall', 'delete', 'rule', "name=$FirewallRule WireGuard"))
    if (Test-Path $singbox) {
        [void](Invoke-Native $netsh @('advfirewall', 'firewall', 'add', 'rule', "name=$FirewallRule WireGuard", 'dir=in',
            'action=allow', 'protocol=UDP', "program=$singbox", 'enable=yes', 'profile=any'))
        Write-Log "Windows Firewall: inbound UDP allowed for $singbox (WireGuard)" 'OK'
    }
}

# ----------------------------------------------------------------------------- shortcuts

function New-AppShortcut([string]$Folder, [string]$Name, [string]$Target, [string]$Icon, [string]$Description) {
    if (-not $Folder -or -not (Test-Path $Folder)) { return }
    $path = Join-Path $Folder ($Name + '.lnk')
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = $Target
    $link.WorkingDirectory = $AppDir
    $link.Description = $Description
    $link.WindowStyle = 7   # the launcher's console starts minimized
    if (Test-Path $Icon) { $link.IconLocation = "$Icon,0" }
    $link.Save()
    # "Run as administrator" (the VPN / server needs it): flag 0x20 at byte 0x15 of the .lnk file
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $bytes[0x15] = $bytes[0x15] -bor 0x20
    [System.IO.File]::WriteAllBytes($path, $bytes)
}

function Install-Shortcuts {
    if ($Role -eq 'client') {
        $name = 'TapikVPN'; $target = Join-Path $AppDir 'run.bat'; $icon = Join-Path $AppDir 'assets\tapik.ico'
        $desc = 'TapikVPN client'
    } else {
        $name = 'Tapik Bridge'; $target = Join-Path $AppDir 'bridge_server.bat'; $icon = Join-Path $AppDir 'assets\bridge.ico'
        $desc = 'Tapik Bridge server panel'
    }
    $desktop = [Environment]::GetFolderPath('Desktop')
    $menu = Join-Path ([Environment]::GetFolderPath('Programs')) 'TapikVPN'
    New-Dir $menu
    New-AppShortcut $desktop $name $target $icon $desc
    New-AppShortcut $menu $name $target $icon $desc
    Write-Log "Shortcuts: desktop and Start menu ($name)" 'OK'
}

# ----------------------------------------------------------------------------- main

function Get-ProfileProtocols {
    $path = Join-Path $AppDir 'profiles.json'
    if (-not (Test-Path $path)) { return @() }
    try {
        $data = Get-Content -Path $path -Raw -Encoding UTF8 | ConvertFrom-Json
        $items = @()
        if ($data -is [System.Array]) { $items = $data }
        elseif ($data.profiles) { $items = @($data.profiles) }
        else { $items = @($data.PSObject.Properties | ForEach-Object { $_.Value }) }
        return @($items | ForEach-Object { $_.protocol } | Where-Object { $_ })
    } catch {
        return @()
    }
}

Set-Location $AppDir
New-Dir $CacheDir
Write-Log "TapikVPN setup ($Role) in $AppDir, $(Get-Arch), PowerShell $($PSVersionTable.PSVersion)"

if ($Only.Count -gt 0) {
    $steps = $Only
} elseif ($Role -eq 'client') {
    $steps = @('python', 'packages', 'singbox', 'shortcuts')
    $protocols = Get-ProfileProtocols
    if ($protocols -contains 'Tor Network') { $steps += 'tor' }
    if ($protocols -contains 'OpenVPN') { $steps += 'openvpn' }
} else {
    # sing-box: WireGuard server and VPN-link upstreams; Tor: the Tor upstream (double VPN)
    $steps = @('python', 'packages', 'singbox', 'tor', 'firewall', 'shortcuts')
}

$failed = @()
$python = $null
foreach ($step in $steps) {
    try {
        switch ($step) {
            'python' { $python = Install-PythonComponent }
            'packages' {
                if (-not $python) { $python = Install-PythonComponent }
                Install-Packages $python
            }
            'singbox' { Install-SingBox }
            'tor' { Install-Tor }
            'openvpn' { Install-OpenVpn }
            'shortcuts' { Install-Shortcuts }
            'firewall' {
                if (-not $python) { $python = Install-PythonComponent }
                Set-BridgeFirewall $python
            }
            default { Write-Log "Unknown step: $step" 'WARN' }
        }
    } catch {
        Write-Log ("{0}: {1}" -f $step, $_.Exception.Message) 'ERROR'
        $failed += $step
    }
}

# Without Python and its packages nothing can start; the other parts only affect some
# connection types (the client installs them again on demand when they are needed).
if ($Only.Count -gt 0) { $fatal = $failed } else { $fatal = @($failed | Where-Object { $_ -in @('python', 'packages') }) }
if ($fatal.Count -gt 0) {
    Write-Log ("Setup failed: {0}. Details: {1}" -f ($fatal -join ', '), $LogFile) 'ERROR'
    exit 1
}
if ($failed.Count -gt 0) {
    Write-Log ("Continuing without: {0} (see {1})" -f ($failed -join ', '), $LogFile) 'WARN'
    if (-not $NoPause -and $Only.Count -eq 0) { Start-Sleep -Seconds 4 }
    exit 0
}
Write-Log 'All requirements are installed.' 'OK'
exit 0
