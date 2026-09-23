#!/bin/bash
# Workbench PID 1: private sysfs/devtmpfs, agent home, Kalip config, then
# sshd and `azima guest`. If either exits, the container exits and Docker
# restarts it.
set -euo pipefail

# The container's /sys is read-only and its /dev has only static nodes; these
# mounts are the Kata VM's own and never reach the host.
mkdir -p /run/azima/root/sys /run/azima/devtmpfs
mountpoint -q /run/azima/root/sys || mount -t sysfs sysfs /run/azima/root/sys
mountpoint -q /run/azima/devtmpfs || mount -t devtmpfs devtmpfs /run/azima/devtmpfs

# Deployments may map the agent to a host service uid so the shared home is
# not owned by an unrelated host account (Kata shares files by numeric id).
if [ -n "${AGENT_UID:-}" ] && [ "$(id -u agent)" != "$AGENT_UID" ]; then
    groupmod -g "$AGENT_UID" agent
    usermod -u "$AGENT_UID" -g "$AGENT_UID" agent
    chown -R agent:agent /home/agent
fi

# The home volume persists user-level tools; seed it on first start.
if [ ! -e /home/agent/.profile ]; then
    cp -rn /etc/skel/. /home/agent/
    chown -R agent:agent /home/agent
fi
mkdir -p /home/agent/.workbench
touch /home/agent/.workbench/apt-packages
chown agent:agent /home/agent /home/agent/.workbench /home/agent/.workbench/apt-packages

# System packages the agent declared are reinstalled after recreation. This
# runs in the background so SSH is available at once.
(
    if grep -q '[^[:space:]]' /home/agent/.workbench/apt-packages; then
        apt-get update && grep -v '^[[:space:]]*#' /home/agent/.workbench/apt-packages \
            | xargs --no-run-if-empty apt-get install -y --no-install-recommends
    fi
) > /run/workbench-apt.log 2>&1 &

# The guest config comes from Kalip in production (KALIP_INIT_URL and
# KALIP_INIT_TOKEN_FILE from the deployment); tests may mount it instead.
export KALIP_INIT_DESTINATION=/run/azima/guest.yaml
if [ -n "${KALIP_INIT_URL:-}" ]; then
    kalip-init --mode 0600
fi

/usr/sbin/sshd -D -e &
sshd_pid=$!
azima guest --config /run/azima/guest.yaml --sysfs-root /run/azima/root --dev-dir /run/azima/devtmpfs --tty-link-dir /dev &
guest_pid=$!
# Only the two services decide the container's life; the apt job may end first.
wait -n "$sshd_pid" "$guest_pid"
