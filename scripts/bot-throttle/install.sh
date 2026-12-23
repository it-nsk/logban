#!/bin/sh
set -eu
cd "$(dirname "$0")"
for tool in python3 ip nft tc systemctl; do
    command -v "$tool" >/dev/null
done
if systemctl is-active --quiet bot-throttle.service; then
    echo "Stop bot-throttle before updating" >&2
    exit 1
fi
install -d /opt/bot-throttle /etc/bot-throttle
install -d -m 0700 /var/lib/bot-throttle /run/bot-throttle
install -m 0644 detector.py network.py /opt/bot-throttle/
install -m 0755 bot-throttle.py /opt/bot-throttle/
for file in config.ini bots.txt whitelist.txt; do
    if [ ! -e "/etc/bot-throttle/$file" ]; then
        install -m 0640 "$file" /etc/bot-throttle/
    fi
done
ln -sfn /opt/bot-throttle/bot-throttle.py /usr/local/sbin/bot-throttle
install -m 0644 bot-throttle.service /etc/systemd/system/
systemctl daemon-reload
