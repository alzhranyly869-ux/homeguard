# HomeGuard

Real-time Suricata EVE -> OCSVM anomaly alerts (alert-only).

## Install
python3 -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install -e .

## List interfaces
homeguard list-ifaces

## Offline test
homeguard monitor \
  --eve suricata/logs/eve.json \
  --model ml/ocsvm.joblib \
  --target-ip 192.168.137.92 \
  --from-begin \
  --offline

## Real-time with existing Suricata service
homeguard monitor \
  --eve /var/log/suricata/eve.json \
  --model ml/ocsvm.joblib \
  --target-mac aa:bb:cc:dd:ee:ff \
  --iface eth0

## Real-time and launch Suricata from HomeGuard
sudo -E .venv/bin/homeguard monitor \
  --run-suricata \
  --iface eth0 \
  --eve /var/log/suricata/eve.json \
  --model ml/ocsvm.joblib \
  --target-mac aa:bb:cc:dd:ee:ff
