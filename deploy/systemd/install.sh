#!/bin/sh
# Install fim-lite as a systemd timer that checks /etc, /usr/bin and /usr/sbin.
set -eu
pip install --quiet git+https://github.com/mirmueezakhtar/fim-lite
install -d -m 700 /etc/fim-lite /var/lib/fim-lite
install -d -m 750 /var/log/fim-lite
[ -f /etc/fim-lite/key ] || fim-lite keygen /etc/fim-lite/key
fim-lite init /etc /usr/bin /usr/sbin \
    --exclude "*.swp" --exclude "mtab" --exclude "adjtime" --exclude "ld.so.cache" \
    --baseline /var/lib/fim-lite/baseline.json --key-file /etc/fim-lite/key
cp fim-lite.service fim-lite.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now fim-lite.timer
echo "done. events go to /var/log/fim-lite/events.json"
