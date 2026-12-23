#!/bin/sh
set -eu
systemctl disable --now bot-throttle.service
/usr/local/sbin/bot-throttle reset
rm -f /etc/systemd/system/bot-throttle.service /usr/local/sbin/bot-throttle
rm -f /opt/bot-throttle/bot-throttle.py /opt/bot-throttle/detector.py /opt/bot-throttle/network.py
systemctl daemon-reload
echo 'Configuration and state retained under /etc/bot-throttle and /var/lib/bot-throttle'
