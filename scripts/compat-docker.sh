#!/usr/bin/env bash
# Try ESS's read-only server features against many Linux distributions, each in a Docker container
# running a real OpenSSH server (see crates/ess-ssh/tests/compat.rs for what is run).
#
#   scripts/compat-docker.sh                # every distribution below
#   scripts/compat-docker.sh debian:12 alpine:3.20
#
# Needs: docker (daemon running), ssh-keygen, cargo. Containers use the host network and listen
# on 127.0.0.1:22100+N; they are removed afterwards. Output goes to compat-out/ (one file each).
set -u
cd "$(dirname "$0")/.."
OUT="$(pwd)/${COMPAT_OUT:-compat-out}"
mkdir -p "$OUT"
IMAGES=("$@")
[ ${#IMAGES[@]} -eq 0 ] && IMAGES=(debian:12 debian:13 ubuntu:22.04 almalinux:9 rockylinux:9 fedora:41 amazonlinux:2023 archlinux:latest opensuse/leap:15 alpine:3.20)

KEY="$OUT/compat_key"
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C ess-compat -f "$KEY"
PUB="$(cat "$KEY.pub")"

# how to get an sshd + sudo onto each family (what a normal server install has)
install_cmd() {
  case "$1" in
    debian:*|ubuntu:*) echo "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq openssh-server sudo >/dev/null" ;;
    alpine:*)          echo "apk add --no-cache openssh sudo shadow >/dev/null" ;;
    archlinux:*)       echo "pacman -Sy --noconfirm --needed openssh sudo >/dev/null" ;;
    opensuse/*)        echo "zypper --non-interactive install -y openssh sudo >/dev/null" ;;
    *)                 echo "(dnf install -y -q openssh-server sudo >/dev/null || yum install -y -q openssh-server sudo >/dev/null)" ;;
  esac
}

# Behind an HTTPS proxy with its own CA (e.g. a sandbox)? Hand both to the containers.
PROXY_ARGS=()
CA="${COMPAT_CA:-${SSL_CERT_FILE:-}}"
if [ -n "${HTTPS_PROXY:-}" ] && [ -f "$CA" ]; then
  PROXY_ARGS=(-v "$CA:/ess-ca.crt:ro" -e HTTPS_PROXY="$HTTPS_PROXY" -e https_proxy="$HTTPS_PROXY" -e SSL_CERT_FILE=/ess-ca.crt -e CURL_CA_BUNDLE=/ess-ca.crt -e REQUESTS_CA_BUNDLE=/ess-ca.crt)
fi
ca_setup='if [ -f /ess-ca.crt ]; then for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/ca-bundle.pem; do [ -e "$f" ] && ! [ -L "$f" ] && cat /ess-ca.crt >> "$f"; done; mkdir -p /etc/ssl/certs; [ -e /etc/ssl/certs/ca-certificates.crt ] || cp /ess-ca.crt /etc/ssl/certs/ca-certificates.crt; for c in /etc/dnf/dnf.conf /etc/yum.conf; do [ -f $c ] && echo "sslcacert=/ess-ca.crt" >> $c; done; fi'

i=0
for img in "${IMAGES[@]}"; do
  port=$((22100 + i)); i=$((i + 1))
  name="ess-compat-$(echo "$img" | tr '/:' '__')"
  docker rm -f "$name" >/dev/null 2>&1
  script="set -e; $ca_setup
$(install_cmd "$img")
useradd -m -s /bin/sh essc 2>/dev/null || adduser -D -s /bin/sh essc
printf 'essc:EssCompat-1\nroot:EssCompat-1\n' | chpasswd
mkdir -p /home/essc/.ssh /run/sshd /var/run/sshd
printf '%s\n' \"\$PUB\" > /home/essc/.ssh/authorized_keys
chmod 700 /home/essc/.ssh; chmod 600 /home/essc/.ssh/authorized_keys; chown -R essc /home/essc/.ssh
mkdir -p /etc/sudoers.d; echo 'essc ALL=(ALL) ALL' > /etc/sudoers.d/essc; chmod 440 /etc/sudoers.d/essc
ssh-keygen -A >/dev/null
exec \$(command -v sshd || echo /usr/sbin/sshd) -D -e -p $port -o ListenAddress=127.0.0.1 -o PasswordAuthentication=no"
  docker run -d --network host --name "$name" -e PUB="$PUB" "${PROXY_ARGS[@]}" "$img" sh -c "$script" >/dev/null 2>"$OUT/$name.docker.err" || echo "could not start $img"
done

# wait for every sshd (or give up on it), then run the checks one after another
i=0
for img in "${IMAGES[@]}"; do
  port=$((22100 + i)); i=$((i + 1))
  name="ess-compat-$(echo "$img" | tr '/:' '__')"
  up=0
  for _ in $(seq 1 240); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then up=1; break; fi
    [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = "true" ] || break
    sleep 1
  done
  log="$OUT/$name.txt"
  if [ $up -eq 1 ]; then
    ESS_COMPAT_PORT=$port ESS_COMPAT_USER=essc ESS_COMPAT_KEY="$KEY" ESS_COMPAT_NAME="$img" ESS_COMPAT_SUDO="EssCompat-1" \
      cargo test -q -p ess-ssh --test compat -- --ignored --nocapture >"$log" 2>&1
    echo "== $img: $(grep -c 'PROBLEM' "$log") problem(s)"
  else
    docker logs "$name" >"$log" 2>&1
    echo "== $img: sshd did not come up (see $log)"
  fi
  docker rm -f "$name" >/dev/null 2>&1
done
