#!/usr/bin/env bash
# Prepares an AWS instance for the commit that is checked out (docs/deployment.md): builds the
# images, and starts Sieve now and on every boot. deploy/aws.yaml runs it on the first boot, as
# root with AWS_DEFAULT_REGION set. Run it again after checking out another commit.
set -euo pipefail
cd "$(dirname "$0")/.."

cat > /etc/systemd/system/sieve.service <<UNIT
[Unit]
Description=Sieve (docs/deployment.md)
Requires=docker.service
Wants=network-online.target
After=docker.service network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=AWS_DEFAULT_REGION=${AWS_DEFAULT_REGION:?}
ExecStart=/usr/bin/python3 $PWD/deploy/start.py
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload

python3 scripts/build_images.py
systemctl enable sieve.service
systemctl restart --no-block sieve.service
