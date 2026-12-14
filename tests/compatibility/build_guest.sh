#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive HOME=/root
cd "$(mktemp -d /var/tmp/work.XXXXXXXX)"
mount -o ro /dev/vdc /mnt
tar -xzf /mnt/go.tar.gz -C /opt
tar -xzf /mnt/source.tar.gz
export PATH=/opt/go/bin:$PATH
if ! command -v musl-gcc || ! command -v as; then
apt-get update -q >/tmp/apt.log 2>&1 || { tail -8 /tmp/apt.log; exit 1; }
apt-get install -y --no-install-recommends musl-tools binutils gcc libc6-dev >/tmp/deps.log 2>&1 || { tail /tmp/deps.log; exit 1; }
fi
go version
go mod download

export CC=musl-gcc CGO_ENABLED=1
go build -trimpath -ldflags '-linkmode external -extldflags "-static"' -o logban ./cmd/logban
go test -trimpath ./... -count=1
# Only a fully tested binary reaches the result disk.
tar czf /dev/vdd logban
