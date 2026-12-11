#!/usr/bin/env bash
# The organization story on separate machines: two "servers" (Docker containers, each with its own
# accounts, sudoers and a real OpenSSH server) and the host and the members' PCs in the test process,
# every member coming from a different source address.
#
#   scripts/org-multi-docker.sh              # run it
#   ESS_MULTI_IMAGE=ubuntu:22.04 scripts/org-multi-docker.sh
#
# Needs: docker (daemon running), cargo, root. The containers use the host network and listen on
# 127.0.0.11:22201 and 127.0.0.12:22202; they are removed afterwards. The test is
# app/src-tauri/src/org/e2e_multi.rs (ignored unless ESS_MULTI_* is set, so a plain `cargo test` never touches Docker).
set -u
cd "$(dirname "$0")/.."
IMG="${ESS_MULTI_IMAGE:-debian:12}"
BASE=ess-multi-base
OUT="$(pwd)/${MULTI_OUT:-multi-out}"
mkdir -p "$OUT"

PROXY_ARGS=()
CA="${COMPAT_CA:-${SSL_CERT_FILE:-}}"
if [ -n "${HTTPS_PROXY:-}" ] && [ -f "$CA" ]; then
  PROXY_ARGS=(-v "$CA:/ess-ca.crt:ro" -e HTTPS_PROXY="$HTTPS_PROXY" -e https_proxy="$HTTPS_PROXY" -e SSL_CERT_FILE=/ess-ca.crt)
fi
cleanup() { docker rm -f ess-multi-a ess-multi-b ess-multi-prep >/dev/null 2>&1; }
trap cleanup EXIT
cleanup

# one image with an sshd and sudo, like a normal server install
if ! docker image inspect "$BASE" >/dev/null 2>&1; then
  echo "== preparing $BASE from $IMG"
  docker run --name ess-multi-prep --network host "${PROXY_ARGS[@]}" "$IMG" sh -c '
    set -e
    if [ -f /ess-ca.crt ]; then cat /ess-ca.crt >> /etc/ssl/certs/ca-certificates.crt 2>/dev/null || true; fi
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq openssh-server sudo ca-certificates >/dev/null
    mkdir -p /run/sshd
    ssh-keygen -A >/dev/null' || { echo "could not prepare the image"; exit 1; }
  docker commit ess-multi-prep "$BASE" >/dev/null
  docker rm -f ess-multi-prep >/dev/null
fi

start() { # name address port
  docker run -d --network host --name "$1" "$BASE" sh -c "
    set -e
    useradd -m -s /bin/bash essadmin && usermod -p '*' essadmin
    echo 'essadmin:Admin-Sudo-1' | chpasswd
    mkdir -p /home/essadmin/.ssh && : > /home/essadmin/.ssh/authorized_keys   # the test installs its own key
    chmod 700 /home/essadmin/.ssh; chmod 600 /home/essadmin/.ssh/authorized_keys; chown -R essadmin: /home/essadmin/.ssh
    echo 'essadmin ALL=(ALL) ALL' > /etc/sudoers.d/essadmin; chmod 440 /etc/sudoers.d/essadmin
    mkdir -p /run/sshd
    rm -f /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null   # every machine has host keys of its own
    exec /usr/sbin/sshd -D -e -p $3 -o ListenAddress=$2 -o PasswordAuthentication=no -o UsePAM=no -o PidFile=/run/sshd-ess.pid" >/dev/null
}
start ess-multi-a 127.0.0.11 22201
start ess-multi-b 127.0.0.12 22202
for spec in "127.0.0.11 22201" "127.0.0.12 22202"; do
  set -- $spec; up=0
  for _ in $(seq 1 60); do (exec 3<>"/dev/tcp/$1/$2") 2>/dev/null && { up=1; break; }; sleep 1; done
  [ $up -eq 1 ] || { echo "sshd $1:$2 did not come up"; docker logs ess-multi-a ess-multi-b 2>&1 | tail -20; exit 1; }
done
echo "== servers up: A=127.0.0.11:22201  B=127.0.0.12:22202"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/tgt_ess}" CARGO_INCREMENTAL=0 cargo test -p ess-app --features host --lib org::e2e_multi -- --ignored --nocapture --test-threads=1 2>&1 | tee "$OUT/transcript.txt"
exit "${PIPESTATUS[0]}"
