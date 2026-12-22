#!/usr/bin/env bash
# Install the log shipper on the honeypot: every 5 minutes, new Cowrie log
# lines are uploaded to S3 (raw/), where the Lambda counts them.
#
# What it does:
#   1. installs boto3 from Ubuntu's packages
#   2. copies ship_logs.py to /opt/honeypot-shipper/
#   3. checks that the instance has an IAM role (no access keys are used)
#   4. creates a systemd timer that runs the shipper every 5 minutes, as the
#      cowrie user, with read-only access to the rest of the system
#   5. runs it once now; with --backfill it also uploads the older rotated
#      log files, so the dashboard covers everything since the first day
#
# BEFORE running, in the AWS console:
#   - create the IAM role "honeypot-shipper" (s3:PutObject on <bucket>/raw/*)
#   - attach it to the instance: EC2 > Actions > Security > Modify IAM role
#
# Copy this script and pipeline/ship_logs.py to the server (same folder), e.g.
#   scp -i <key> -P 22222 pipeline/ship_logs.py setup/install_shipper.sh ubuntu@<server>:
# then on the server, as ubuntu:
#   sudo BUCKET=<bucket name> bash install_shipper.sh --backfill
#
# Safe to run more than once (it keeps the shipper's position). Use
# --backfill only on the first install; running it again is harmless (the
# Lambda skips files it has already counted) but uploads them again.
#
# Check it later with:
#   systemctl list-timers honeypot-shipper.timer
#   journalctl -u honeypot-shipper --since today

set -euo pipefail

COWRIE_LOG_DIR=/home/cowrie/my-honeypot/var/log/cowrie
INSTALL_DIR=/opt/honeypot-shipper
STATE_DIR=/var/lib/honeypot-shipper
BACKFILL=false
[ "${1:-}" = "--backfill" ] && BACKFILL=true

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo: sudo BUCKET=<bucket name> bash $0 [--backfill]" >&2
    exit 1
fi
if [ -z "${BUCKET:-}" ]; then
    echo "BUCKET is not set: sudo BUCKET=<bucket name> bash $0 [--backfill]" >&2
    exit 1
fi

# ship_logs.py next to this script, or in pipeline/ if the whole repo was copied
HERE="$(cd "$(dirname "$0")" && pwd)"
SHIPPER=""
for candidate in "$HERE/ship_logs.py" "$HERE/../pipeline/ship_logs.py"; do
    [ -f "$candidate" ] && SHIPPER="$candidate" && break
done
if [ -z "$SHIPPER" ]; then
    echo "ship_logs.py not found: copy it next to this script." >&2
    exit 1
fi

# --- 1. boto3 ----------------------------------------------------------------
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y python3-boto3

# --- 2. The script -----------------------------------------------------------
install -d -m 755 "$INSTALL_DIR"
install -m 755 "$SHIPPER" "$INSTALL_DIR/ship_logs.py"

# --- 3. Region and IAM role --------------------------------------------------
# the region comes from the instance metadata (IMDSv2), unless REGION is given
if [ -z "${REGION:-}" ]; then
    TOKEN=$(curl -sf -X PUT http://169.254.169.254/latest/api/token \
        -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
    REGION=$(curl -sf -H "X-aws-ec2-metadata-token: $TOKEN" \
        http://169.254.169.254/latest/meta-data/placement/region)
fi
echo "Region: $REGION"

if ! IDENTITY=$(sudo -u cowrie AWS_DEFAULT_REGION="$REGION" \
        python3 "$INSTALL_DIR/ship_logs.py" --check 2>/dev/null); then
    echo "No AWS credentials: attach the IAM role to this instance first" >&2
    echo "(EC2 > your instance > Actions > Security > Modify IAM role)." >&2
    exit 1
fi
echo "Uploading as: $IDENTITY"

# --- 4. systemd service and timer --------------------------------------------
cat > /etc/systemd/system/honeypot-shipper.service <<EOF
[Unit]
Description=Ship new Cowrie log lines to S3
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=cowrie
Group=cowrie
Environment=BUCKET=$BUCKET
Environment=AWS_DEFAULT_REGION=$REGION
Environment=LOG_DIR=$COWRIE_LOG_DIR
Environment=STATE_FILE=$STATE_DIR/state.json
ExecStart=/usr/bin/python3 $INSTALL_DIR/ship_logs.py
# creates $STATE_DIR, owned by cowrie; the only place it can write
StateDirectory=honeypot-shipper
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
NoNewPrivileges=yes
EOF

cat > /etc/systemd/system/honeypot-shipper.timer <<EOF
[Unit]
Description=Ship new Cowrie log lines to S3 every 5 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now honeypot-shipper.timer

# --- 5. First run (and backfill) ---------------------------------------------
echo
echo "First run..."
# "start" waits until the run has finished
if ! systemctl start honeypot-shipper.service; then
    journalctl -u honeypot-shipper -n 20 --no-pager -o cat
    echo >&2
    echo "The first run failed (see above). AccessDenied: check the role's policy" >&2
    echo "allows s3:PutObject on arn:aws:s3:::$BUCKET/raw/*" >&2
    exit 1
fi
journalctl -u honeypot-shipper -n 3 --no-pager -o cat

if $BACKFILL; then
    echo
    echo "Uploading older rotated log files..."
    sudo -u cowrie BUCKET="$BUCKET" AWS_DEFAULT_REGION="$REGION" \
        LOG_DIR="$COWRIE_LOG_DIR" STATE_FILE="$STATE_DIR/state.json" \
        python3 "$INSTALL_DIR/ship_logs.py" --backfill
fi

# --- Check -------------------------------------------------------------------
echo
systemctl list-timers honeypot-shipper.timer --no-pager
echo
echo "Done. New log lines are uploaded to s3://$BUCKET/raw/ every 5 minutes."
echo "Logs of the shipper: journalctl -u honeypot-shipper --since today"
