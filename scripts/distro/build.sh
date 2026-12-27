#!/bin/sh
# Builds what a test machine needs (as root, from a copy of the repository in /root/ess: the tests remember the
# paths they were built at, and the machines unpack the sources to the same place). Leaves pack.tgz and src.tgz in $1.
set -e
out=$1
export HOME=/root DEBIAN_FRONTEND=noninteractive CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_STRIP=true
apt-get update -q >/dev/null
apt-get install -y -q musl-tools build-essential python3 >/dev/null
command -v /root/.cargo/bin/rustup >/dev/null 2>&1 || curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.101.0
. /root/.cargo/env
rustup toolchain install 1.101.0 --profile minimal
rustup default 1.101.0
T=x86_64-unknown-linux-musl
rustup target add $T
cd /root/ess
cargo build --release -p ess-ssh --example report_dump --example batch_dump --example helper_dump --target $T
cargo test --release -p ess-ssh -p ess-host --target $T --no-run --message-format=json > /root/msgs.json
rm -rf /root/pack; mkdir -p /root/pack/bin /root/pack/t "$out"
for x in report_dump batch_dump helper_dump; do cp target/$T/release/examples/$x /root/pack/bin/; done
python3 - <<'PY'
import json, shutil, os
for l in open('/root/msgs.json'):
    try: m = json.loads(l)
    except ValueError: continue
    if m.get('reason') == 'compiler-artifact' and m.get('executable') and m['profile']['test']:
        if 'example' in m['target']['kind']: continue
        crate = os.path.basename(os.path.dirname(m['manifest_path']))
        kind = 'lib' if 'lib' in m['target']['kind'] else m['target']['name']
        shutil.copy(m['executable'], f'/root/pack/t/{crate}+{kind}')
PY
tar czf "$out/pack.tgz" -C /root/pack bin t
tar czf "$out/src.tgz" --exclude=./target --exclude=./.git --exclude=node_modules -C /root/ess .
chmod 644 "$out"/*.tgz
