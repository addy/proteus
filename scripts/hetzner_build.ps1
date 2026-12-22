param(
    [ValidateSet("up", "down", "reap", "status", "ssh", "setup", "sync", "test", "dev", "release", "release-host", "install", "clean", "prune")]
    [string]$Target = "release",
    [string]$ServerName = $(if ($env:HETZNER_SERVER) { $env:HETZNER_SERVER } else { "proteus-builder" }),
    [string]$VolumeName = $(if ($env:HETZNER_VOLUME) { $env:HETZNER_VOLUME } else { "proteus-cache" }),
    [int]$VolumeSizeGB = $(if ($env:HETZNER_VOLUME_GB) { [int]$env:HETZNER_VOLUME_GB } else { 10 }),
    [string]$FirewallName = $(if ($env:HETZNER_FIREWALL) { $env:HETZNER_FIREWALL } else { "proteus-builder-fw" }),
    [string]$SshKeyName = $(if ($env:HETZNER_SSH_KEY_NAME) { $env:HETZNER_SSH_KEY_NAME } else { "proteus-builder" }),
    [string]$SshKeyPath = $(if ($env:HETZNER_SSH_KEY) { $env:HETZNER_SSH_KEY } else { (Join-Path $env:USERPROFILE ".ssh\proteus_hetzner_ed25519") }),
    [string]$Location = $(if ($env:HETZNER_LOCATION) { $env:HETZNER_LOCATION } else { "hel1" }),
    [string]$ServerType = $(if ($env:HETZNER_SERVER_TYPE) { $env:HETZNER_SERVER_TYPE } else { "auto" }),
    [string]$Image = $(if ($env:HETZNER_IMAGE) { $env:HETZNER_IMAGE } else { "auto" }),
    [string]$Workspace = $(if ($env:HETZNER_WORKSPACE) { $env:HETZNER_WORKSPACE } else { "" }),
    [string]$RemoteUser = "builder",
    [int]$IdleMinutes = $(if ($env:HETZNER_IDLE_MINUTES) { [int]$env:HETZNER_IDLE_MINUTES } else { 25 }),
    [int]$OrphanMinutes = 45,
    [switch]$AutoDown,
    [switch]$Force,
    [switch]$AllowExpensive
)

$ErrorActionPreference = "Stop"

$AllowedServerTypes = @("cx33", "cx43", "cpx32", "cpx42")
if (-not $AllowExpensive -and $env:HETZNER_ALLOW_EXPENSIVE -eq "1") {
    $AllowExpensive = $true
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    function Get-WorkspaceSlug {
        if ($Workspace) {
            $raw = $Workspace
        } else {
            $leaf = Split-Path -Leaf $RepoRoot
            if ($leaf.ToLowerInvariant() -eq "proteus") {
                $raw = "proteus"
            } else {
                $raw = "wt-$leaf"
            }
        }
        $slug = [System.Text.RegularExpressions.Regex]::Replace($raw, '[^a-zA-Z0-9._-]', '-')
        if (-not $slug) { $slug = "proteus" }
        return $slug
    }

    $WorkspaceSlug = Get-WorkspaceSlug
    $RemoteWsDir = "/mnt/proteus/workspaces/$WorkspaceSlug"
    $ProteusStateDir = Join-Path $env:USERPROFILE ".proteus"
    New-Item -ItemType Directory -Force -Path $ProteusStateDir | Out-Null
    $ReaperLog = Join-Path $ProteusStateDir "hetzner-reaper.log"
    $UnreachableFile = Join-Path $ProteusStateDir "hetzner-unreachable.txt"

    function Write-ReaperLog {
        param([string]$Message)
        $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        Add-Content -Path $ReaperLog -Value "[$ts] $Message" -ErrorAction SilentlyContinue
    }

    function Assert-ServerTypeAllowed {
        if ($ServerType -eq "auto") { return }
        if (-not $AllowExpensive -and ($AllowedServerTypes -notcontains $ServerType)) {
            throw "Server type '$ServerType' is blocked by cost guardrail. Allowed types: $($AllowedServerTypes -join ', '). Pass -AllowExpensive (or HETZNER_ALLOW_EXPENSIVE=1) only if you intentionally need a pricier tier."
        }
    }

    function Enter-LocalLock {
        param([string]$LockName, [int]$TimeoutSeconds = 120)
        $lockPath = Join-Path $ProteusStateDir "$LockName.lock"
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while ($true) {
            try {
                return [System.IO.File]::Open($lockPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
            } catch {
                if ((Get-Date) -ge $deadline) {
                    throw "Timed out waiting for local lock '$lockPath'"
                }
                Start-Sleep -Milliseconds 500
            }
        }
    }

    function Exit-LocalLock {
        param($LockStream)
        if ($LockStream) {
            try { $LockStream.Close(); $LockStream.Dispose() } catch {}
        }
    }

    function Get-HcloudBin {
        $cmd = Get-Command hcloud -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
        $local = Join-Path $env:USERPROFILE ".local\bin\hcloud.exe"
        if (Test-Path $local) { return $local }
        throw "hcloud CLI not found. Install via 'winget install HetznerCloud.CLI' or place hcloud.exe in $local"
    }

    function Get-SshTools {
        # Prefer an OpenSSH binary with hybrid post-quantum KEX (ML-KEM-768 / sntrup761) when available.
        $candidates = @()
        $gitSsh = "C:\Program Files\Git\usr\bin\ssh.exe"
        if (Test-Path $gitSsh) {
            $candidates += @{ Ssh = $gitSsh; Scp = "C:\Program Files\Git\usr\bin\scp.exe" }
        }
        $sysSsh = (Get-Command ssh.exe -ErrorAction SilentlyContinue)
        $sysScp = (Get-Command scp.exe -ErrorAction SilentlyContinue)
        if ($sysSsh) {
            $candidates += @{ Ssh = $sysSsh.Source; Scp = $(if ($sysScp) { $sysScp.Source } else { "scp.exe" }) }
        }

        $best = $null
        foreach ($cand in $candidates) {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                $kexList = & $cand.Ssh -Q kex 2>$null
                if ($LASTEXITCODE -ne 0 -or -not $kexList) { continue }
                $pq = @()
                foreach ($alg in @("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")) {
                    if ($kexList -contains $alg) { $pq += $alg }
                }
                if ($pq.Count -gt 0) {
                    $pq += "curve25519-sha256"
                    return @{ Ssh = $cand.Ssh; Scp = $cand.Scp; Kex = ($pq -join ","); HasPQ = $true }
                }
                if (-not $best) {
                    $best = @{ Ssh = $cand.Ssh; Scp = $cand.Scp; Kex = "curve25519-sha256"; HasPQ = $false }
                }
            } catch {
                continue
            } finally {
                $ErrorActionPreference = $prevEap
            }
        }
        if ($best) { return $best }
        throw "Could not find a working ssh.exe binary"
    }

    $Hcloud = Get-HcloudBin
    $SshTools = Get-SshTools

    function Invoke-Hcloud {
        param([string[]]$ArgsList, [switch]$AllowFail)
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $out = & $Hcloud @ArgsList 2>&1
            $rc = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        $text = (($out | ForEach-Object { $_.ToString() }) -join "`n").Trim()
        if (-not $AllowFail -and $rc -ne 0) {
            throw "hcloud $($ArgsList -join ' ') failed (exit $rc): $text"
        }
        return @{ Code = $rc; Output = $text }
    }

    function Get-ServerInfo {
        $res = Invoke-Hcloud @("server", "describe", $ServerName, "-o", "json") -AllowFail
        if ($res.Code -ne 0 -or -not $res.Output) { return $null }
        return ($res.Output | ConvertFrom-Json)
    }

    function Get-ServerLocation {
        param($Srv)
        if ($Srv.location -and $Srv.location.name) { return $Srv.location.name }
        if ($Srv.datacenter -and $Srv.datacenter.location -and $Srv.datacenter.location.name) { return $Srv.datacenter.location.name }
        return $Location
    }

    function Get-PublicIpCidr {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $ip = (curl.exe -fsS --max-time 5 https://api.ipify.org 2>$null)
            if ($ip) { $ip = $ip.Trim() }
            if ($ip -match '^\d{1,3}(\.\d{1,3}){3}$') { return "$ip/32" }
        } catch {} finally {
            $ErrorActionPreference = $prevEap
        }
        throw "Could not find out this machine's public IPv4 address, and SSH is only opened for that address. Try again later."
    }

    function Ensure-SshKey {
        $pubPath = "$SshKeyPath.pub"
        if (-not (Test-Path $SshKeyPath) -or -not (Test-Path $pubPath)) {
            throw "SSH key not found at '$SshKeyPath'. Generate one first: ssh-keygen -t ed25519 -a 100 -f `"$SshKeyPath`" -C `"proteus-hetzner`""
        }
        $check = Invoke-Hcloud @("ssh-key", "describe", $SshKeyName) -AllowFail
        if ($check.Code -ne 0) {
            Write-Host "==> Uploading SSH public key '$pubPath' to Hetzner as '$SshKeyName'..."
            Invoke-Hcloud @("ssh-key", "create", "--name", $SshKeyName, "--public-key-from-file", $pubPath) | Out-Null
        }
        return (Get-Content -Raw -Path $pubPath).Trim()
    }

    function Ensure-Volume {
        $check = Invoke-Hcloud @("volume", "describe", $VolumeName) -AllowFail
        if ($check.Code -ne 0) {
            Write-Host "==> Creating ${VolumeSizeGB} GB persistent cache volume '$VolumeName' in $Location..."
            Invoke-Hcloud @("volume", "create", "--name", $VolumeName, "--size", "$VolumeSizeGB", "--location", $Location, "--format", "ext4") | Out-Null
        }
    }

    function Ensure-Firewall {
        $cidr = Get-PublicIpCidr
        $rulesJson = "[{`"direction`":`"in`",`"protocol`":`"tcp`",`"port`":`"22`",`"source_ips`":[`"$cidr`"],`"description`":`"SSH from builder client`"}]"
        $tmpRules = [System.IO.Path]::GetTempFileName()
        try {
            [System.IO.File]::WriteAllText($tmpRules, $rulesJson, [System.Text.UTF8Encoding]::new($false))
            $check = Invoke-Hcloud @("firewall", "describe", $FirewallName) -AllowFail
            if ($check.Code -ne 0) {
                Write-Host "==> Creating Hetzner firewall '$FirewallName' (SSH 22 allowed only from $cidr)..."
                Invoke-Hcloud @("firewall", "create", "--name", $FirewallName, "--rules-file", $tmpRules) | Out-Null
            } else {
                Write-Host "==> Updating firewall '$FirewallName' SSH rule for $cidr..."
                Invoke-Hcloud @("firewall", "replace-rules", $FirewallName, "--rules-file", $tmpRules) | Out-Null
            }
        } finally {
            Remove-Item -Force -ErrorAction SilentlyContinue $tmpRules
        }
    }

    # When this computer's public address changes, the firewall blocks it until the rule is updated.
    function Update-FirewallIfBlocked {
        param([string]$Ip)
        $tcp = [System.Net.Sockets.TcpClient]::new()
        try { if ($tcp.ConnectAsync($Ip, 22).Wait(5000)) { return } } catch {} finally { $tcp.Dispose() }
        try { Ensure-Firewall } catch { Write-Host "==> $_" }
    }

    function Resolve-ImageName {
        if ($Image -ne "auto") { return $Image }
        foreach ($cand in @("debian-13", "debian-12", "ubuntu-24.04")) {
            $res = Invoke-Hcloud @("image", "describe", "--architecture", "x86", $cand) -AllowFail
            if ($res.Code -eq 0) { return $cand }
        }
        return "debian-12"
    }

    function Get-SshArgs {
        param([string]$Ip)
        $isMsys = ($SshTools.Ssh -like "*\Git\*")
        $knownHosts = if ($isMsys -or $env:OS -ne "Windows_NT") { "/dev/null" } else { "NUL" }
        $argsList = @(
            "-i", $SshKeyPath,
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=$knownHosts",
            "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=4"
        )
        if ($SshTools.Kex) {
            $argsList += @("-o", "KexAlgorithms=$($SshTools.Kex)")
        }
        return $argsList
    }

    function Invoke-RemoteSsh {
        param([string]$Ip, [string]$Command)
        $sshArgs = Get-SshArgs $Ip
        $unixCmd = $Command.Replace("`r`n", "`n")
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $unixCmd | & $SshTools.Ssh @sshArgs "$RemoteUser@$Ip" "sed '1s/^\xef\xbb\xbf//' | tr -d '\r' | bash -l -s"
            $rc = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($rc -ne 0) {
            throw "Remote SSH command failed with exit code $rc"
        }
    }

    function Invoke-RemoteCapture {
        param([string]$Ip, [string]$Command)
        $sshArgs = Get-SshArgs $Ip
        $unixCmd = $Command.Replace("`r`n", "`n")
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $out = $unixCmd | & $SshTools.Ssh @sshArgs "$RemoteUser@$Ip" "sed '1s/^\xef\xbb\xbf//' | tr -d '\r' | bash -l -s" 2>&1
            $rc = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        return @{ Code = $rc; Output = (($out | ForEach-Object { $_.ToString() }) -join "`n").Trim() }
    }

    function Get-RemoteActivityState {
        param([string]$Ip)
        Update-FirewallIfBlocked $Ip
        $probeScript = @'
set -euo pipefail
mkdir -p /tmp/proteus-active-jobs
active=""
for f in /tmp/proteus-active-jobs/*.lease; do
  [ -e "$f" ] || continue
  pid=$(awk -F= '/^pid=/{print $2}' "$f" 2>/dev/null || true)
  ws=$(awk -F= '/^workspace=/{print $2}' "$f" 2>/dev/null || true)
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    active="${active}${active:+,}${ws:-unknown}(pid=${pid})"
  else
    rm -f "$f"
  fi
done
now=$(date +%s)
last=0
if [ -f /tmp/proteus-last-activity ]; then
  last=$(cat /tmp/proteus-last-activity 2>/dev/null || echo 0)
fi
[ "${last:-0}" -gt 0 ] || last=$now
idle=$((now - last))
echo "ACTIVE=${active}"
echo "IDLE_SECS=${idle}"
'@
        $res = Invoke-RemoteCapture $Ip $probeScript
        if ($res.Code -ne 0) {
            return @{ Reachable = $false; Active = ""; IdleSecs = 0 }
        }
        $active = ""
        $idle = 0
        foreach ($line in ($res.Output -split "`n")) {
            if ($line -match '^ACTIVE=(.*)$') { $active = $Matches[1].Trim() }
            elseif ($line -match '^IDLE_SECS=(\d+)$') { $idle = [int]$Matches[1] }
        }
        return @{ Reachable = $true; Active = $active; IdleSecs = $idle }
    }

    function Ensure-BuilderUp {
        param([switch]$RefreshFirewall)
        Assert-ServerTypeAllowed
        $lock = Enter-LocalLock "hetzner-up" 180
        try {
            $srv = Get-ServerInfo
            if ($srv) {
                $ip = $srv.public_net.ipv4.ip
                if ($RefreshFirewall) { Ensure-Firewall } else { Update-FirewallIfBlocked $ip }
                $loc = Get-ServerLocation $srv
                Write-Host "==> Reusing running Hetzner builder '$ServerName' ($($srv.server_type.name) in $loc, $ip, workspace=$WorkspaceSlug)"
                return $ip
            }

            $pubKey = Ensure-SshKey
            Ensure-Volume
            Ensure-Firewall

            $img = Resolve-ImageName
            $types = if ($ServerType -eq "auto") { @("cx43", "cx33", "cpx32", "cpx42") } else { @($ServerType) }

            $cloudInit = @"
#cloud-config
package_update: true
packages:
  - make
  - python3
  - curl
  - tar
  - unzip
  - bzip2
  - git
  - gcc
  - libc6-dev
  - ca-certificates
  - util-linux

users:
  - name: $RemoteUser
    shell: /bin/bash
    groups: [sudo]
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
    ssh_authorized_keys:
      - $pubKey

write_files:
  - path: /etc/ssh/sshd_config.d/99-proteus-hardening.conf
    permissions: '0644'
    content: |
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      ChallengeResponseAuthentication no
      PubkeyAuthentication yes
      PermitRootLogin no
      AllowUsers $RemoteUser
      MaxAuthTries 3
      X11Forwarding no
      AllowAgentForwarding no

runcmd:
  - |
    set -euo pipefail
    PQ_LIST=""
    for alg in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com curve25519-sha256; do
      if ssh -Q kex 2>/dev/null | grep -Fxq "`$alg"; then
        PQ_LIST="`${PQ_LIST:+`$PQ_LIST,}`$alg"
      fi
    done
    if [ -n "`$PQ_LIST" ]; then
      echo "KexAlgorithms `$PQ_LIST" >> /etc/ssh/sshd_config.d/99-proteus-hardening.conf
    fi
    if sshd -t; then
      systemctl reload ssh || systemctl reload sshd || true
    else
      rm -f /etc/ssh/sshd_config.d/99-proteus-hardening.conf
    fi
  - |
    set -euo pipefail
    for i in `$(seq 1 30); do
      VOL_DEV=`$(ls /dev/disk/by-id/scsi-0HC_Volume_* 2>/dev/null | head -n 1 || true)
      if [ -n "`$VOL_DEV" ]; then break; fi
      sleep 1
    done
    if [ -n "`${VOL_DEV:-}" ]; then
      if ! blkid "`$VOL_DEV" >/dev/null 2>&1; then
        mkfs.ext4 -F "`$VOL_DEV"
      fi
      mkdir -p /mnt/proteus
      mount -o discard,defaults,noatime "`$VOL_DEV" /mnt/proteus
    else
      mkdir -p /mnt/proteus
    fi
    mkdir -p /mnt/proteus/shared /mnt/proteus/workspaces
    # Seamless migration from legacy /mnt/proteus/proteus layout
    if [ -d /mnt/proteus/proteus ] && [ ! -L /mnt/proteus/proteus ] && [ ! -e /mnt/proteus/workspaces/proteus ]; then
      if [ -d /mnt/proteus/proteus/third_party ] && [ ! -L /mnt/proteus/proteus/third_party ] && [ ! -e /mnt/proteus/shared/third_party ]; then
        mv /mnt/proteus/proteus/third_party /mnt/proteus/shared/third_party
      fi
      mv /mnt/proteus/proteus /mnt/proteus/workspaces/proteus
    fi
    mkdir -p /mnt/proteus/shared/third_party /mnt/proteus/workspaces/proteus
    ln -sfn /mnt/proteus/shared/third_party /mnt/proteus/workspaces/proteus/third_party
    chown -R ${RemoteUser}:${RemoteUser} /mnt/proteus
    ln -sfn /mnt/proteus/workspaces/proteus /home/${RemoteUser}/proteus
    chown -h ${RemoteUser}:${RemoteUser} /home/${RemoteUser}/proteus
    mkdir -p /tmp/proteus-active-jobs
    chmod 1777 /tmp/proteus-active-jobs
    date +%s > /tmp/proteus-last-activity
    chown ${RemoteUser}:${RemoteUser} /tmp/proteus-last-activity
  - touch /var/lib/proteus-builder-ready
"@

            $tmpInit = [System.IO.Path]::GetTempFileName()
            try {
                [System.IO.File]::WriteAllText($tmpInit, $cloudInit.Replace("`r`n", "`n"), [System.Text.UTF8Encoding]::new($false))
                $created = $false
                $chosenType = ""
                foreach ($t in $types) {
                    Write-Host "==> Provisioning '$ServerName' ($t, $img) in $Location with volume '$VolumeName'..."
                    $res = Invoke-Hcloud @(
                        "server", "create",
                        "--name", $ServerName,
                        "--type", $t,
                        "--image", $img,
                        "--location", $Location,
                        "--ssh-key", $SshKeyName,
                        "--volume", $VolumeName,
                        "--firewall", $FirewallName,
                        "--user-data-from-file", $tmpInit,
                        "--label", "project=proteus",
                        "--label", "role=builder"
                    ) -AllowFail
                    if ($res.Code -eq 0) {
                        $created = $true
                        $chosenType = $t
                        break
                    }
                    Write-Warning "Could not create server type '$t' in $Location ($($res.Output)). Trying next fallback..."
                }
                if (-not $created) {
                    throw "Failed to create Hetzner builder in $Location for any of: $($types -join ', ')"
                }
            } finally {
                Remove-Item -Force -ErrorAction SilentlyContinue $tmpInit
            }

            $srv = Get-ServerInfo
            $ip = $srv.public_net.ipv4.ip
            $kexNote = if ($SshTools.HasPQ) { "hybrid PQ KEX ($($SshTools.Kex.Split(',')[0]))" } else { "curve25519-sha256" }
            Write-Host "==> Created $ServerName ($chosenType) at $ip. Waiting for cloud-init & SSH ($kexNote)..."

            $sshArgs = Get-SshArgs $ip
            $ready = $false
            for ($i = 0; $i -lt 60; $i++) {
                $prevEap = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                try {
                    $probe = & $SshTools.Ssh @sshArgs "$RemoteUser@$ip" "test -f /var/lib/proteus-builder-ready && echo READY" 2>$null
                    $rc = $LASTEXITCODE
                } finally {
                    $ErrorActionPreference = $prevEap
                }
                if ($rc -eq 0 -and ($probe -match "READY")) {
                    $ready = $true
                    break
                }
                Start-Sleep -Seconds 3
            }
            if (-not $ready) {
                throw "Timed out waiting for builder $ip to finish cloud-init."
            }
            Write-Host "==> Builder ready at $ip (workspace=$WorkspaceSlug)!"
            return $ip
        } finally {
            Exit-LocalLock $lock
        }
    }

    function Stop-Builder {
        param([switch]$ForceStop, [string]$Reason = "manual down")
        $srv = Get-ServerInfo
        if (-not $srv) {
            Write-Host "==> No running server named '$ServerName'. Volume '$VolumeName' remains preserved."
            return $false
        }
        $ip = $srv.public_net.ipv4.ip

        if (-not $ForceStop) {
            $state = Get-RemoteActivityState $ip
            if (-not $state.Reachable) {
                Write-Host "==> '$ServerName' doesn't answer, so builds may still be running. Skipping teardown (pass -Force to delete it anyway)."
                return $false
            }
            if ($state.Active) {
                Write-Host "==> Active build(s) still running on '$ServerName': $($state.Active). Skipping teardown (pass -Force to override)."
                return $false
            }
        }

        Write-Host "==> Unmounting cache volume cleanly on $ip..."
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $sshArgs = Get-SshArgs $ip
            & $SshTools.Ssh @sshArgs "$RemoteUser@$ip" "sync && sudo umount /mnt/proteus 2>/dev/null || true" 2>$null | Out-Null
        } catch {} finally {
            $ErrorActionPreference = $prevEap
        }

        Write-Host "==> Detaching volume '$VolumeName'..."
        Invoke-Hcloud @("volume", "detach", $VolumeName) -AllowFail | Out-Null
        Start-Sleep -Seconds 2

        Write-Host "==> Deleting server '$ServerName' to stop hourly billing ($Reason)..."
        Invoke-Hcloud @("server", "delete", $ServerName) | Out-Null
        Write-Host "==> Deleted '$ServerName'. Persistent cache volume '$VolumeName' preserved in $Location (~EUR 0.57/mo)."
        return $true
    }

    # Minutes since the first of the missed checks in a row. The reaper runs every 15 minutes. After a
    # longer gap, for example because this computer was off, the count starts again.
    function Get-UnreachableMinutes {
        param([string]$ServerId)
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $first = $now
        if ("$(Get-Content $UnreachableFile -ErrorAction SilentlyContinue)" -match "^$ServerId (\d+) (\d+)$" -and
            $now - $Matches[2] -le 30 * 60) {
            $first = [long]$Matches[1]
        }
        Set-Content -Path $UnreachableFile -Value "$ServerId $first $now"
        return ($now - $first) / 60.0
    }

    function Invoke-Reap {
        $srv = Get-ServerInfo
        if (-not $srv) { return }
        $ip = $srv.public_net.ipv4.ip

        $state = Get-RemoteActivityState $ip
        if (-not $state.Reachable) {
            # A busy server can miss a check, so its age alone is no reason to delete it.
            $goneMins = Get-UnreachableMinutes $srv.id
            if ($goneMins -ge $OrphanMinutes) {
                $msg = "Server '$ServerName' ($ip) unreachable for $([math]::Round($goneMins,1))m (>= ${OrphanMinutes}m). Force-deleting orphan."
                Write-Host "==> $msg"
                Write-ReaperLog $msg
                Stop-Builder -ForceStop -Reason "unreachable orphan" | Out-Null
            } else {
                Write-Host "==> Server '$ServerName' ($ip) unreachable for $([math]::Round($goneMins,1))m (< ${OrphanMinutes}m); waiting."
            }
            return
        }
        Remove-Item $UnreachableFile -ErrorAction SilentlyContinue

        if ($state.Active) {
            Write-Host "==> Reaper: active build(s) running ($($state.Active)); keeping '$ServerName' up."
            return
        }

        $idleMins = $state.IdleSecs / 60.0
        if ($idleMins -ge $IdleMinutes) {
            $msg = "Server '$ServerName' ($ip) idle for $([math]::Round($idleMins,1))m (>= ${IdleMinutes}m) with no active jobs. Reaping."
            Write-Host "==> $msg"
            Write-ReaperLog $msg
            Stop-Builder -ForceStop -Reason "idle auto-reap (${IdleMinutes}m)" | Out-Null
        } else {
            Write-Host "==> Reaper: '$ServerName' idle for $([math]::Round($idleMins,1))m (< ${IdleMinutes}m); keeping up."
        }
    }

    function Sync-Sources {
        param([string]$Ip)
        New-Item -ItemType Directory -Force -Path "build" | Out-Null
        $randId = [System.Guid]::NewGuid().ToString("N").Substring(0, 8)
        $archive = "build/.hetzner-sync-$randId.tar.gz"
        $remoteTar = "/tmp/.hetzner-sync-$WorkspaceSlug-$randId.tar.gz"
        if (Test-Path $archive) { Remove-Item -Force $archive }

        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & tar.exe --exclude="*.o" --exclude="*.d" --exclude=".DS_Store" --exclude="__pycache__" `
                -czf $archive Makefile src tests assets scripts
            $tarRc = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($tarRc -ne 0) { throw "tar.exe failed (exit $tarRc)" }

        $sshArgs = Get-SshArgs $Ip
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $SshTools.Scp @sshArgs $archive "${RemoteUser}@${Ip}:${remoteTar}"
            $scpRc = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        Remove-Item -Force -ErrorAction SilentlyContinue $archive
        if ($scpRc -ne 0) { throw "scp upload failed (exit $scpRc)" }

        $syncCmd = @'
set -euo pipefail
mkdir -p /mnt/proteus/shared/third_party /mnt/proteus/workspaces /tmp/proteus-active-jobs
WS_DIR="REMOTE_WS_PLACEHOLDER"
SLUG="WS_SLUG_PLACEHOLDER"
TAR_FILE="REMOTE_TAR_PLACEHOLDER"
mkdir -p "$WS_DIR"
ln -sfn /mnt/proteus/shared/third_party "$WS_DIR/third_party"
date +%s > /tmp/proteus-last-activity

exec 9>"/tmp/proteus-ws-${SLUG}.lock"
flock 9

LEASE="/tmp/proteus-active-jobs/${SLUG}-sync-$$.lease"
printf 'pid=%s\nworkspace=%s\nop=sync\n' "$$" "$SLUG" > "$LEASE"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp" "$TAR_FILE" "$LEASE"; date +%s > /tmp/proteus-last-activity' EXIT

cd "$WS_DIR"
tar -xzf "$TAR_FILE" -C "$tmp"
python3 - "$tmp" "$PWD" <<'PY'
import os, shutil, sys
src_root, dst_root = sys.argv[1], sys.argv[2]
items = ['Makefile', 'src', 'tests', 'assets', 'scripts']
changed = 0
removed = 0

def sync_file(sp, dp):
    global changed
    if os.path.isfile(dp):
        with open(sp, 'rb') as f1, open(dp, 'rb') as f2:
            if f1.read() == f2.read():
                return
    os.makedirs(os.path.dirname(dp) or '.', exist_ok=True)
    shutil.copyfile(sp, dp)
    os.utime(dp, None)
    changed += 1

for item in items:
    sp = os.path.join(src_root, item)
    dp = os.path.join(dst_root, item)
    if not os.path.exists(sp):
        continue
    if os.path.isfile(sp):
        sync_file(sp, dp)
    else:
        seen = set()
        for r, dirs, files in os.walk(sp):
            rel = os.path.relpath(r, sp)
            d_dir = dp if rel == '.' else os.path.join(dp, rel)
            os.makedirs(d_dir, exist_ok=True)
            for fn in files:
                sf = os.path.join(r, fn)
                df = os.path.join(d_dir, fn)
                seen.add(os.path.normpath(os.path.relpath(df, dp)))
                sync_file(sf, df)
        for r, dirs, files in os.walk(dp, topdown=False):
            for fn in files:
                df = os.path.join(r, fn)
                relf = os.path.normpath(os.path.relpath(df, dp))
                if relf not in seen:
                    os.remove(df)
                    removed += 1
            if r != dp and not os.listdir(r):
                os.rmdir(r)

print(f'Synced to {dst_root}: {changed} updated, {removed} removed')
PY
'@
        $script = $syncCmd.
            Replace("REMOTE_WS_PLACEHOLDER", $RemoteWsDir).
            Replace("WS_SLUG_PLACEHOLDER", $WorkspaceSlug).
            Replace("REMOTE_TAR_PLACEHOLDER", $remoteTar)
        Invoke-RemoteSsh $Ip $script
    }

    function Pull-Artifact {
        param([string]$Ip, [string]$RemoteRelPath, [string]$LocalRelPath)
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $LocalRelPath) | Out-Null
        $sshArgs = Get-SshArgs $Ip
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & $SshTools.Scp @sshArgs "${RemoteUser}@${Ip}:${RemoteWsDir}/${RemoteRelPath}" $LocalRelPath
            $rc = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($rc -ne 0) { throw "Failed to pull $RemoteRelPath (exit $rc)" }
        Write-Host "==> Pulled $LocalRelPath"
    }

    function Invoke-RemoteBuild {
        param([string]$Ip, [string]$MakeTarget)
        Sync-Sources $Ip
        $buildCmd = @'
set -euo pipefail
WS_DIR="REMOTE_WS_PLACEHOLDER"
SLUG="WS_SLUG_PLACEHOLDER"
TARGET="MAKE_TARGET_PLACEHOLDER"

mkdir -p /mnt/proteus/shared/third_party /tmp/proteus-active-jobs "$WS_DIR"
ln -sfn /mnt/proteus/shared/third_party "$WS_DIR/third_party"
date +%s > /tmp/proteus-last-activity

exec 9>"/tmp/proteus-ws-${SLUG}.lock"
flock 9

LEASE="/tmp/proteus-active-jobs/${SLUG}-${TARGET}-$$.lease"
printf 'pid=%s\nworkspace=%s\nop=%s\n' "$$" "$SLUG" "$TARGET" > "$LEASE"
# /tmp is kept in memory, so every run gets a folder of its own there and removes it.
export TMPDIR="/tmp/proteus-run-$$"
trap 'rm -rf "$TMPDIR" || true; rm -f "$LEASE"; date +%s > /tmp/proteus-last-activity' EXIT
for old in /tmp/proteus-run-*; do kill -0 "${old##*-}" 2>/dev/null || rm -rf "$old" || true; done
mkdir -p "$TMPDIR"

cd "$WS_DIR"
if [ ! -x third_party/cosmocc/bin/cosmoc++ ]; then
  (
    flock 8
    if [ ! -x third_party/cosmocc/bin/cosmoc++ ]; then
      echo "==> Bootstrapping cosmocc & third-party deps into shared volume..."
      make fetch
    fi
  ) 8>/tmp/proteus-fetch.lock
fi

# Two builds at a time. More wouldn't finish sooner, and together they could use up the memory.
waiting=""
until { exec 7>/tmp/proteus-build-1.lock && flock -n 7; } || { exec 7>/tmp/proteus-build-2.lock && flock -n 7; }; do
  [ -n "$waiting" ] || echo "==> Two other builds are running. Waiting until one of them is done..."
  waiting=yes
  sleep 2
done

# One job per GB of free memory, but at least 2 and no more than there are cores.
jobs=$(( $(awk '/^MemAvailable:/ { print $2 }' /proc/meminfo) / 1048576 ))
[ "$jobs" -le "$(nproc)" ] || jobs=$(nproc)
[ "$jobs" -ge 2 ] || jobs=2
echo "==> Building '${TARGET}' in workspace '${SLUG}' with ${jobs} jobs..."
# Neither a test that hangs nor a program that it leaves behind may keep the place of this build.
# Its input is empty, because this script is read from the same place: a test could swallow the rest.
rc=0
timeout -k 30 30m make -j"$jobs" "$TARGET" 7>&- < /dev/null || rc=$?
[ "$rc" -ne 124 ] || echo "==> Stopped '${TARGET}', because it wasn't done after 30 minutes."
[ "$rc" -eq 0 ] || exit "$rc"

avail_mb=$(df -Pm /mnt/proteus | awk 'NR==2{print $4}')
if [ "${avail_mb:-9999}" -lt 1536 ]; then
  echo "==> Warning: proteus-cache volume has only ${avail_mb} MiB free. Run 'hetzner_build.ps1 prune' to clear old worktree builds."
fi
'@
        $script = $buildCmd.
            Replace("REMOTE_WS_PLACEHOLDER", $RemoteWsDir).
            Replace("WS_SLUG_PLACEHOLDER", $WorkspaceSlug).
            Replace("MAKE_TARGET_PLACEHOLDER", $MakeTarget)
        Invoke-RemoteSsh $Ip $script
    }

    switch ($Target) {
        "status" {
            $srv = Get-ServerInfo
            if ($srv) {
                $loc = Get-ServerLocation $srv
                $ip = $srv.public_net.ipv4.ip
                Write-Host "Server:    $($srv.name) ($($srv.status)) | type=$($srv.server_type.name) ($($srv.server_type.cores) vCPU / $($srv.server_type.memory) GB RAM) | loc=$loc | ip=$ip | created=$($srv.created)"
                $state = Get-RemoteActivityState $ip
                if ($state.Reachable) {
                    $act = if ($state.Active) { $state.Active } else { "none" }
                    Write-Host "Activity:  idle=$([math]::Round($state.IdleSecs / 60.0, 1))m | active_jobs=$act | auto_reap=${IdleMinutes}m"
                } else {
                    Write-Host "Activity:  SSH unreachable"
                }
                Write-Host "Reminder:  Run '.\scripts\hetzner_build.ps1 down' when finished (or let the ${IdleMinutes}m idle reaper clean it up)."
            } else {
                Write-Host "Server:    OFF (not running, EUR 0/hr)"
            }
            $vol = Invoke-Hcloud @("volume", "describe", $VolumeName, "-o", "json") -AllowFail
            if ($vol.Code -eq 0 -and $vol.Output) {
                $v = $vol.Output | ConvertFrom-Json
                Write-Host "Volume:    $($v.name) ($($v.size) GB in $($v.location.name), attached_server=$($v.server))"
            } else {
                Write-Host "Volume:    Not created yet (will be created on first 'up')"
            }
            Write-Host "Workspace: $WorkspaceSlug ($RemoteWsDir)"
        }
        "up" {
            Ensure-BuilderUp -RefreshFirewall | Out-Null
        }
        "down" {
            Stop-Builder -ForceStop:$Force | Out-Null
        }
        "reap" {
            Invoke-Reap
        }
        "ssh" {
            $ip = Ensure-BuilderUp
            $sshArgs = Get-SshArgs $ip
            & $SshTools.Ssh @sshArgs "$RemoteUser@$ip"
        }
        default {
            $ip = Ensure-BuilderUp
            try {
                switch ($Target) {
                    "sync" {
                        Sync-Sources $ip
                    }
                    "setup" {
                        Sync-Sources $ip
                        Invoke-RemoteSsh $ip "set -euo pipefail; cd '$RemoteWsDir'; flock /tmp/proteus-fetch.lock make fetch; date +%s > /tmp/proteus-last-activity"
                    }
                    "test" {
                        Invoke-RemoteBuild $ip "test"
                    }
                    "dev" {
                        Invoke-RemoteBuild $ip "dev"
                        Pull-Artifact $ip "build/proteus-dev.com" "build/proteus-dev.com"
                    }
                    "release" {
                        Invoke-RemoteBuild $ip "release"
                        Pull-Artifact $ip "build/proteus.com" "build/proteus.com"
                    }
                    "release-host" {
                        Invoke-RemoteBuild $ip "release-host"
                        Pull-Artifact $ip "build/proteus-host.com" "build/proteus-host.com"
                    }
                    "install" {
                        Invoke-RemoteBuild $ip "release"
                        Pull-Artifact $ip "build/proteus.com" "build/proteus.com"
                        $binDir = Join-Path $env:USERPROFILE ".local\bin"
                        New-Item -ItemType Directory -Force -Path $binDir | Out-Null
                        $dest = Join-Path $binDir "proteus.exe"
                        Copy-Item -Force -Path "build\proteus.com" -Destination $dest
                        Write-Host "==> Installed $dest"
                    }
                    "clean" {
                        Invoke-RemoteSsh $ip "rm -rf '$RemoteWsDir/build' && date +%s > /tmp/proteus-last-activity && echo 'Cleaned build/ for workspace $WorkspaceSlug (kept shared third_party/)'"
                    }
                    "prune" {
                        $pruneDays = if ($Force) { 0 } else { 7 }
                        Invoke-RemoteSsh $ip "set -euo pipefail; find /mnt/proteus/workspaces -mindepth 1 -maxdepth 1 -type d ! -name proteus -mtime +${pruneDays} -print -exec rm -rf {} +; df -h /mnt/proteus"
                    }
                }
            } finally {
                if ($AutoDown) {
                    Stop-Builder -ForceStop:$Force -Reason "AutoDown" | Out-Null
                } else {
                    Write-Host "==> Builder '$ServerName' ($ip) kept warm for session reuse (auto-reaps after ${IdleMinutes}m idle, or run '.\scripts\hetzner_build.ps1 down')."
                }
            }
        }
    }
} finally {
    Pop-Location
}
