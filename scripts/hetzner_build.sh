#!/usr/bin/env bash
set -euo pipefail

CMD="${1:-release}"
SERVER_NAME="${HETZNER_SERVER:-proteus-builder}"
VOLUME_NAME="${HETZNER_VOLUME:-proteus-cache}"
VOLUME_SIZE_GB="${HETZNER_VOLUME_GB:-10}"
FIREWALL_NAME="${HETZNER_FIREWALL:-proteus-builder-fw}"
SSH_KEY_NAME="${HETZNER_SSH_KEY_NAME:-proteus-builder}"
SSH_KEY_PATH="${HETZNER_SSH_KEY:-$HOME/.ssh/proteus_hetzner_ed25519}"
LOCATION="${HETZNER_LOCATION:-hel1}"
SERVER_TYPE="${HETZNER_SERVER_TYPE:-auto}"
IMAGE="${HETZNER_IMAGE:-auto}"
REMOTE_USER="builder"
AUTO_DOWN="${HETZNER_AUTO_DOWN:-0}"
FORCE="${HETZNER_FORCE:-0}"
ALLOW_EXPENSIVE="${HETZNER_ALLOW_EXPENSIVE:-0}"
IDLE_MINUTES="${HETZNER_IDLE_MINUTES:-25}"
ORPHAN_MINUTES=45

ALLOWED_TYPES=(cx33 cx43 cpx32 cpx42)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ -n "${HETZNER_WORKSPACE:-}" ]]; then
    RAW_WS="$HETZNER_WORKSPACE"
else
    LEAF="$(basename "$ROOT_DIR")"
    # tr instead of ${LEAF,,}, which the bash 3.2 of macOS doesn't know
    if [[ "$(printf '%s' "$LEAF" | tr '[:upper:]' '[:lower:]')" == "proteus" ]]; then
        RAW_WS="proteus"
    else
        RAW_WS="wt-${LEAF}"
    fi
fi
WORKSPACE_SLUG="$(printf '%s' "$RAW_WS" | sed 's/[^a-zA-Z0-9._-]/-/g')"
[[ -n "$WORKSPACE_SLUG" ]] || WORKSPACE_SLUG="proteus"
REMOTE_WS_DIR="/mnt/proteus/workspaces/${WORKSPACE_SLUG}"

STATE_DIR="$HOME/.proteus"
mkdir -p "$STATE_DIR"

# Locate hcloud CLI (native or WSL Windows .local/bin)
HCLOUD=""
if command -v hcloud >/dev/null 2>&1; then
    HCLOUD="hcloud"
elif command -v hcloud.exe >/dev/null 2>&1; then
    HCLOUD="hcloud.exe"
elif [[ -f /proc/sys/fs/binfmt_misc/WSLInterop ]] && command -v cmd.exe >/dev/null 2>&1 && command -v wslpath >/dev/null 2>&1; then
    WIN_HOME_RAW="$(cmd.exe /c echo %USERPROFILE% 2>/dev/null | tr -d '\r' || true)"
    if [[ -n "$WIN_HOME_RAW" ]]; then
        WIN_HOME="$(wslpath -u "$WIN_HOME_RAW" 2>/dev/null || true)"
        if [[ -n "$WIN_HOME" && -x "$WIN_HOME/.local/bin/hcloud.exe" ]]; then
            HCLOUD="$WIN_HOME/.local/bin/hcloud.exe"
        fi
        if [[ ! -f "$SSH_KEY_PATH" && -n "$WIN_HOME" && -f "$WIN_HOME/.ssh/proteus_hetzner_ed25519" ]]; then
            SSH_KEY_PATH="$WIN_HOME/.ssh/proteus_hetzner_ed25519"
        fi
    fi
fi
if [[ -z "$HCLOUD" ]]; then
    echo "Error: hcloud CLI not found on PATH" >&2
    exit 1
fi

assert_server_type_allowed() {
    if [[ "$SERVER_TYPE" == "auto" || "$ALLOW_EXPENSIVE" == "1" ]]; then
        return
    fi
    for t in "${ALLOWED_TYPES[@]}"; do
        if [[ "$t" == "$SERVER_TYPE" ]]; then return; fi
    done
    echo "Error: server type '$SERVER_TYPE' blocked by cost guardrail (allowed: ${ALLOWED_TYPES[*]}). Set HETZNER_ALLOW_EXPENSIVE=1 to override." >&2
    exit 1
}

# Detect hybrid post-quantum KEX support in local ssh
PQ_LIST=""
for alg in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com curve25519-sha256; do
    if ssh -Q kex 2>/dev/null | grep -Fxq "$alg"; then
        PQ_LIST="${PQ_LIST:+$PQ_LIST,}$alg"
    fi
done

SSH_OPTS=(
    -i "$SSH_KEY_PATH"
    -o BatchMode=yes
    -o IdentitiesOnly=yes
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR
    -o ConnectTimeout=10
    -o ServerAliveInterval=15
    -o ServerAliveCountMax=4
)
if [[ -n "$PQ_LIST" ]]; then
    SSH_OPTS+=(-o "KexAlgorithms=$PQ_LIST")
fi

get_server_ip() {
    "$HCLOUD" server ip "$SERVER_NAME" 2>/dev/null | tr -d '\r' || true
}

get_public_cidr() {
    local ip
    ip="$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null | tr -d '\r' || true)"
    if [[ ! "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "Error: could not find out this machine's public IPv4 address, and SSH is only opened for that address. Try again later." >&2
        return 1
    fi
    echo "${ip}/32"
}

ensure_ssh_key() {
    local pub="${SSH_KEY_PATH}.pub"
    if [[ ! -f "$SSH_KEY_PATH" || ! -f "$pub" ]]; then
        echo "Error: SSH key not found at $SSH_KEY_PATH" >&2
        echo "Generate one: ssh-keygen -t ed25519 -a 100 -f '$SSH_KEY_PATH' -C 'proteus-hetzner'" >&2
        exit 1
    fi
    if ! "$HCLOUD" ssh-key describe "$SSH_KEY_NAME" >/dev/null 2>&1; then
        echo "==> Uploading SSH public key '$pub' to Hetzner as '$SSH_KEY_NAME'..." >&2
        "$HCLOUD" ssh-key create --name "$SSH_KEY_NAME" --public-key-from-file "$pub" >/dev/null
    fi
}

ensure_volume() {
    if ! "$HCLOUD" volume describe "$VOLUME_NAME" >/dev/null 2>&1; then
        echo "==> Creating ${VOLUME_SIZE_GB} GB persistent cache volume '$VOLUME_NAME' in $LOCATION..." >&2
        "$HCLOUD" volume create --name "$VOLUME_NAME" --size "$VOLUME_SIZE_GB" --location "$LOCATION" --format ext4 >/dev/null
    fi
}

ensure_firewall() {
    local cidr tmp_rules
    cidr="$(get_public_cidr)" || exit 1  # inside $(...), a failure doesn't stop the script by itself
    tmp_rules="$(mktemp)"
    printf '[{"direction":"in","protocol":"tcp","port":"22","source_ips":["%s"],"description":"SSH from builder client"}]\n' "$cidr" >"$tmp_rules"
    if ! "$HCLOUD" firewall describe "$FIREWALL_NAME" >/dev/null 2>&1; then
        echo "==> Creating firewall '$FIREWALL_NAME' (SSH 22 allowed only from $cidr)..." >&2
        "$HCLOUD" firewall create --name "$FIREWALL_NAME" --rules-file "$tmp_rules" >/dev/null
    else
        echo "==> Updating firewall '$FIREWALL_NAME' SSH rule for $cidr..." >&2
        "$HCLOUD" firewall replace-rules "$FIREWALL_NAME" --rules-file "$tmp_rules" >/dev/null
    fi
    rm -f "$tmp_rules"
}

# When this machine's public address changes, the firewall blocks it until the rule is updated.
update_firewall_if_blocked() {
    ssh -n "${SSH_OPTS[@]}" "${REMOTE_USER}@$1" true 2>/dev/null || (ensure_firewall) || true
}

resolve_image() {
    if [[ "$IMAGE" != "auto" ]]; then
        echo "$IMAGE"
        return
    fi
    for cand in debian-13 debian-12 ubuntu-24.04; do
        if "$HCLOUD" image describe --architecture x86 "$cand" >/dev/null 2>&1; then
            echo "$cand"
            return
        fi
    done
    echo "debian-12"
}

remote_activity_probe() {
    local ip="$1"
    update_firewall_if_blocked "$ip"
    ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${ip}" 'bash -s' <<'EOF'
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
echo "ACTIVE=${active}"
echo "IDLE_SECS=$((now - last))"
EOF
}

ensure_up() {
    local refresh_fw="${1:-0}"
    assert_server_type_allowed

    exec 7>"$STATE_DIR/hetzner-up.lock"
    flock -w 180 7 || { echo "Error: timed out waiting for local hetzner-up.lock" >&2; exit 1; }

    local ip
    ip="$(get_server_ip)"
    if [[ -n "$ip" ]]; then
        if [[ "$refresh_fw" == "1" ]]; then ensure_firewall; else update_firewall_if_blocked "$ip"; fi
        echo "==> Reusing running Hetzner builder '$SERVER_NAME' ($ip, workspace=$WORKSPACE_SLUG)" >&2
        flock -u 7
        echo "$ip"
        return
    fi

    ensure_ssh_key
    ensure_volume
    ensure_firewall

    local img pub_key tmp_init
    img="$(resolve_image)"
    pub_key="$(tr -d '\r\n' <"${SSH_KEY_PATH}.pub")"
    tmp_init="$(mktemp)"
    cat >"$tmp_init" <<EOF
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
  - name: ${REMOTE_USER}
    shell: /bin/bash
    groups: [sudo]
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
    ssh_authorized_keys:
      - ${pub_key}

write_files:
  - path: /etc/ssh/sshd_config.d/99-proteus-hardening.conf
    permissions: '0644'
    content: |
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      ChallengeResponseAuthentication no
      PubkeyAuthentication yes
      PermitRootLogin no
      AllowUsers ${REMOTE_USER}
      MaxAuthTries 3
      X11Forwarding no
      AllowAgentForwarding no

runcmd:
  - |
    set -euo pipefail
    PQ_LIST=""
    for alg in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com curve25519-sha256; do
      if ssh -Q kex 2>/dev/null | grep -Fxq "\$alg"; then
        PQ_LIST="\${PQ_LIST:+\$PQ_LIST,}\$alg"
      fi
    done
    if [ -n "\$PQ_LIST" ]; then
      echo "KexAlgorithms \$PQ_LIST" >> /etc/ssh/sshd_config.d/99-proteus-hardening.conf
    fi
    if sshd -t; then
      systemctl reload ssh || systemctl reload sshd || true
    else
      rm -f /etc/ssh/sshd_config.d/99-proteus-hardening.conf
    fi
  - |
    set -euo pipefail
    for i in \$(seq 1 30); do
      VOL_DEV=\$(ls /dev/disk/by-id/scsi-0HC_Volume_* 2>/dev/null | head -n 1 || true)
      if [ -n "\$VOL_DEV" ]; then break; fi
      sleep 1
    done
    if [ -n "\${VOL_DEV:-}" ]; then
      if ! blkid "\$VOL_DEV" >/dev/null 2>&1; then
        mkfs.ext4 -F "\$VOL_DEV"
      fi
      mkdir -p /mnt/proteus
      mount -o discard,defaults,noatime "\$VOL_DEV" /mnt/proteus
    else
      mkdir -p /mnt/proteus
    fi
    mkdir -p /mnt/proteus/shared /mnt/proteus/workspaces
    if [ -d /mnt/proteus/proteus ] && [ ! -L /mnt/proteus/proteus ] && [ ! -e /mnt/proteus/workspaces/proteus ]; then
      if [ -d /mnt/proteus/proteus/third_party ] && [ ! -L /mnt/proteus/proteus/third_party ] && [ ! -e /mnt/proteus/shared/third_party ]; then
        mv /mnt/proteus/proteus/third_party /mnt/proteus/shared/third_party
      fi
      mv /mnt/proteus/proteus /mnt/proteus/workspaces/proteus
    fi
    mkdir -p /mnt/proteus/shared/third_party /mnt/proteus/workspaces/proteus
    ln -sfn /mnt/proteus/shared/third_party /mnt/proteus/workspaces/proteus/third_party
    chown -R ${REMOTE_USER}:${REMOTE_USER} /mnt/proteus
    ln -sfn /mnt/proteus/workspaces/proteus /home/${REMOTE_USER}/proteus
    chown -h ${REMOTE_USER}:${REMOTE_USER} /home/${REMOTE_USER}/proteus
    mkdir -p /tmp/proteus-active-jobs
    chmod 1777 /tmp/proteus-active-jobs
    date +%s > /tmp/proteus-last-activity
    chown ${REMOTE_USER}:${REMOTE_USER} /tmp/proteus-last-activity
  - touch /var/lib/proteus-builder-ready
EOF

    local types
    if [[ "$SERVER_TYPE" == "auto" ]]; then
        types=(cx43 cx33 cpx32 cpx42)
    else
        types=("$SERVER_TYPE")
    fi

    local created=0 chosen=""
    for t in "${types[@]}"; do
        echo "==> Provisioning '$SERVER_NAME' ($t, $img) in $LOCATION with volume '$VOLUME_NAME'..." >&2
        if "$HCLOUD" server create \
            --name "$SERVER_NAME" \
            --type "$t" \
            --image "$img" \
            --location "$LOCATION" \
            --ssh-key "$SSH_KEY_NAME" \
            --volume "$VOLUME_NAME" \
            --firewall "$FIREWALL_NAME" \
            --user-data-from-file "$tmp_init" \
            --label project=proteus \
            --label role=builder >/dev/null; then
            created=1
            chosen="$t"
            break
        fi
        echo "Warning: server type '$t' unavailable in $LOCATION; trying fallback..." >&2
    done
    rm -f "$tmp_init"

    if [[ "$created" -ne 1 ]]; then
        flock -u 7
        echo "Error: failed to create Hetzner builder in $LOCATION" >&2
        exit 1
    fi

    ip="$(get_server_ip)"
    echo "==> Created $SERVER_NAME ($chosen) at $ip. Waiting for cloud-init & SSH..." >&2
    local ready=0
    for _ in $(seq 1 60); do
        if ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${ip}" "test -f /var/lib/proteus-builder-ready" >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 3
    done
    flock -u 7
    if [[ "$ready" -ne 1 ]]; then
        echo "Error: timed out waiting for builder $ip to finish cloud-init" >&2
        exit 1
    fi
    echo "==> Builder ready at $ip (workspace=$WORKSPACE_SLUG)!" >&2
    echo "$ip"
}

stop_builder() {
    local force_stop="${1:-$FORCE}"
    local ip
    ip="$(get_server_ip)"
    if [[ -z "$ip" ]]; then
        echo "==> No running server named '$SERVER_NAME'. Volume '$VOLUME_NAME' remains preserved."
        return
    fi
    if [[ "$force_stop" != "1" ]]; then
        local probe active
        if ! probe="$(remote_activity_probe "$ip")"; then
            echo "==> '$SERVER_NAME' doesn't answer, so builds may still be running. Skipping teardown (set HETZNER_FORCE=1 to delete it anyway)."
            return
        fi
        active="$(printf '%s\n' "$probe" | awk -F= '/^ACTIVE=/{print $2}')"
        if [[ -n "$active" ]]; then
            echo "==> Active build(s) still running on '$SERVER_NAME': $active. Skipping teardown (set HETZNER_FORCE=1 to override)."
            return
        fi
    fi
    echo "==> Unmounting cache volume cleanly on $ip..."
    ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${ip}" "sync && sudo umount /mnt/proteus 2>/dev/null || true" >/dev/null 2>&1 || true
    echo "==> Detaching volume '$VOLUME_NAME'..."
    "$HCLOUD" volume detach "$VOLUME_NAME" >/dev/null 2>&1 || true
    sleep 2
    echo "==> Deleting server '$SERVER_NAME' to stop hourly billing..."
    "$HCLOUD" server delete "$SERVER_NAME" >/dev/null
    echo "==> Deleted '$SERVER_NAME'. Persistent cache volume '$VOLUME_NAME' preserved in $LOCATION."
}

sync_sources() {
    local ip="$1"
    tar --exclude='*.o' --exclude='*.d' --exclude='.DS_Store' --exclude='__pycache__' \
        -czf - Makefile src tests assets scripts | \
    ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${ip}" "set -euo pipefail
mkdir -p /mnt/proteus/shared/third_party /mnt/proteus/workspaces /tmp/proteus-active-jobs '$REMOTE_WS_DIR'
ln -sfn /mnt/proteus/shared/third_party '$REMOTE_WS_DIR/third_party'
date +%s > /tmp/proteus-last-activity
exec 9>'/tmp/proteus-ws-${WORKSPACE_SLUG}.lock'
flock 9
LEASE='/tmp/proteus-active-jobs/${WORKSPACE_SLUG}-sync-\$\$.lease'
printf 'pid=%s\nworkspace=%s\nop=sync\n' \"\$\$\" '$WORKSPACE_SLUG' > \"\$LEASE\"
tmp=\$(mktemp -d)
trap 'rm -rf \"\$tmp\" \"\$LEASE\"; date +%s > /tmp/proteus-last-activity' EXIT
cd '$REMOTE_WS_DIR'
tar -xzf - -C \"\$tmp\"
python3 - \"\$tmp\" \"\$PWD\" <<'PY'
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
    shutil.copy2(sp, dp)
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
PY"
}

remote_build() {
    local ip="$1" target="$2"
    sync_sources "$ip"
    ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${ip}" "set -euo pipefail
mkdir -p /mnt/proteus/shared/third_party /tmp/proteus-active-jobs '$REMOTE_WS_DIR'
ln -sfn /mnt/proteus/shared/third_party '$REMOTE_WS_DIR/third_party'
date +%s > /tmp/proteus-last-activity
exec 9>'/tmp/proteus-ws-${WORKSPACE_SLUG}.lock'
flock 9
LEASE='/tmp/proteus-active-jobs/${WORKSPACE_SLUG}-${target}-\$\$.lease'
printf 'pid=%s\nworkspace=%s\nop=%s\n' \"\$\$\" '$WORKSPACE_SLUG' '$target' > \"\$LEASE\"
# /tmp is kept in memory, so every run gets a folder of its own there and removes it.
export TMPDIR=\"/tmp/proteus-run-\$\$\"
trap 'rm -rf \"\$TMPDIR\" || true; rm -f \"\$LEASE\"; date +%s > /tmp/proteus-last-activity' EXIT
for old in /tmp/proteus-run-*; do kill -0 \"\${old##*-}\" 2>/dev/null || rm -rf \"\$old\" || true; done
mkdir -p \"\$TMPDIR\"
cd '$REMOTE_WS_DIR'
if [ ! -x third_party/cosmocc/bin/cosmoc++ ]; then
    (
        flock 8
        if [ ! -x third_party/cosmocc/bin/cosmoc++ ]; then
            echo '==> Bootstrapping cosmocc and third-party deps into shared volume...'
            make fetch
        fi
    ) 8>/tmp/proteus-fetch.lock
fi
# Two builds at a time. More wouldn't finish sooner, and together they could use up the memory.
waiting=
until { exec 7>/tmp/proteus-build-1.lock && flock -n 7; } || { exec 7>/tmp/proteus-build-2.lock && flock -n 7; }; do
    [ -n \"\$waiting\" ] || echo '==> Two other builds are running. Waiting until one of them is done...'
    waiting=yes
    sleep 2
done
# One job per GB of free memory, but at least 2 and no more than there are cores.
jobs=\$(( \$(awk '/^MemAvailable:/ { print \$2 }' /proc/meminfo) / 1048576 ))
[ \"\$jobs\" -le \"\$(nproc)\" ] || jobs=\$(nproc)
[ \"\$jobs\" -ge 2 ] || jobs=2
echo \"==> Building '$target' in workspace '$WORKSPACE_SLUG' with \$jobs jobs...\"
# Neither a test that hangs nor a program that it leaves behind may keep the place of this build.
rc=0
timeout -k 30 30m make -j\$jobs '$target' 7>&- < /dev/null || rc=\$?
[ \$rc -ne 124 ] || echo \"==> Stopped '$target', because it wasn't done after 30 minutes.\"
[ \$rc -eq 0 ] || exit \$rc
avail_mb=\$(df -Pm /mnt/proteus | awk 'NR==2{print \$4}')
if [ \"\${avail_mb:-9999}\" -lt 1536 ]; then
    echo \"==> Warning: proteus-cache volume has only \${avail_mb} MiB free. Run 'make remote-prune' to clear old worktree builds.\"
fi"
}

install_local_binary() {
    local bin_path="$PWD/build/proteus.com"
    sh scripts/install_local.sh "$bin_path"
    if [[ -f /proc/sys/fs/binfmt_misc/WSLInterop ]] && command -v cmd.exe >/dev/null 2>&1 && command -v wslpath >/dev/null 2>&1; then
        local win_home_raw win_home
        win_home_raw="$(cmd.exe /c echo %USERPROFILE% 2>/dev/null | tr -d '\r')"
        if [[ -n "$win_home_raw" ]]; then
            win_home="$(wslpath -u "$win_home_raw" 2>/dev/null || true)"
            if [[ -n "$win_home" && -d "$win_home/.local/bin" ]]; then
                cp -f "$bin_path" "$win_home/.local/bin/proteus.exe"
                echo "Installed Windows binary: $win_home_raw\\.local\\bin\\proteus.exe"
            fi
        fi
    fi
}

case "$CMD" in
    status)
        "$HCLOUD" server describe "$SERVER_NAME" 2>/dev/null || echo "Server: OFF (EUR 0/hr)"
        echo "---"
        "$HCLOUD" volume describe "$VOLUME_NAME" 2>/dev/null || echo "Volume: not created yet"
        echo "Workspace: $WORKSPACE_SLUG ($REMOTE_WS_DIR)"
        ;;
    up)
        ensure_up 1 >/dev/null
        ;;
    down)
        stop_builder "$FORCE"
        ;;
    reap)
        IP="$(get_server_ip)"
        [[ -n "$IP" ]] || exit 0
        PROBE="$(remote_activity_probe "$IP" || true)"
        ACTIVE="$(printf '%s\n' "$PROBE" | awk -F= '/^ACTIVE=/{print $2}')"
        IDLE_SECS="$(printf '%s\n' "$PROBE" | awk -F= '/^IDLE_SECS=/{print $2}')"
        if [[ -n "$ACTIVE" ]]; then
            echo "==> Reaper: active build(s) ($ACTIVE); keeping server up."
        elif [[ -n "$IDLE_SECS" && "$IDLE_SECS" -ge $((IDLE_MINUTES * 60)) ]]; then
            echo "==> Reaper: idle ${IDLE_SECS}s (>= ${IDLE_MINUTES}m); deleting server."
            stop_builder 1
        fi
        ;;
    ssh)
        IP="$(ensure_up)"
        exec ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${IP}"
        ;;
    sync|setup|test|dev|release|release-host|install|clean|prune)
        IP="$(ensure_up)"
        cleanup() {
            if [[ "$AUTO_DOWN" == "1" ]]; then
                stop_builder "$FORCE"
            else
                echo "==> Builder '$SERVER_NAME' ($IP) kept warm for session reuse (auto-reaps after ${IDLE_MINUTES}m idle, or run 'make remote-down')."
            fi
        }
        trap cleanup EXIT
        case "$CMD" in
            sync) sync_sources "$IP" ;;
            setup) sync_sources "$IP"; ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${IP}" "set -euo pipefail; cd '$REMOTE_WS_DIR'; flock /tmp/proteus-fetch.lock make fetch; date +%s > /tmp/proteus-last-activity" ;;
            test) remote_build "$IP" test ;;
            dev)
                remote_build "$IP" dev
                mkdir -p build
                scp "${SSH_OPTS[@]}" "${REMOTE_USER}@${IP}:${REMOTE_WS_DIR}/build/proteus-dev.com" build/proteus-dev.com
                echo "==> Pulled build/proteus-dev.com"
                ;;
            release)
                remote_build "$IP" release
                mkdir -p build
                scp "${SSH_OPTS[@]}" "${REMOTE_USER}@${IP}:${REMOTE_WS_DIR}/build/proteus.com" build/proteus.com
                echo "==> Pulled build/proteus.com"
                ;;
            release-host)
                remote_build "$IP" release-host
                mkdir -p build
                scp "${SSH_OPTS[@]}" "${REMOTE_USER}@${IP}:${REMOTE_WS_DIR}/build/proteus-host.com" build/proteus-host.com
                echo "==> Pulled build/proteus-host.com"
                ;;
            install)
                remote_build "$IP" release
                mkdir -p build
                scp "${SSH_OPTS[@]}" "${REMOTE_USER}@${IP}:${REMOTE_WS_DIR}/build/proteus.com" build/proteus.com
                echo "==> Pulled build/proteus.com"
                install_local_binary
                ;;
            clean)
                ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${IP}" "rm -rf '$REMOTE_WS_DIR/build' && date +%s > /tmp/proteus-last-activity && echo 'Cleaned build/ for workspace $WORKSPACE_SLUG (kept shared third_party/)'"
                ;;
            prune)
                PRUNE_DAYS=7
                [[ "$FORCE" == "1" ]] && PRUNE_DAYS=0
                ssh "${SSH_OPTS[@]}" "${REMOTE_USER}@${IP}" "set -euo pipefail; find /mnt/proteus/workspaces -mindepth 1 -maxdepth 1 -type d ! -name proteus -mtime +${PRUNE_DAYS} -print -exec rm -rf {} +; df -h /mnt/proteus"
                ;;
        esac
        ;;
    *)
        echo "Usage: $0 {up|down|reap|status|ssh|setup|sync|test|dev|release|release-host|install|clean|prune}" >&2
        exit 2
        ;;
esac
