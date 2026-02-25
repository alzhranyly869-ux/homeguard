# HomeGuard

Suricata-first hybrid tool for Raspberry Pi.

## Install
python3 -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install -e .

## List interfaces
homeguard list-ifaces

## Offline test (auto-target)
homeguard monitor \
  --mode ids-ml \
  --eve suricata/logs/eve.json \
  --model ml/ocsvm.joblib \
  --from-begin \
  --offline

## Offline test (explicit IP)
homeguard monitor \
  --mode ids-ml \
  --eve suricata/logs/eve.json \
  --model ml/ocsvm.joblib \
  --target-ip 192.168.137.92 \
  --from-begin \
  --offline

## Real-time IDS + ML
sudo -E .venv/bin/homeguard monitor \
  --mode ids-ml \
  --run-suricata \
  --iface eth0 \
  --eve /var/log/suricata/eve.json \
  --model ml/ocsvm.joblib

## Real-time IPS + ML
# Configure Suricata inline separately, then:
sudo -E .venv/bin/homeguard monitor \
  --mode ips-ml \
  --iface eth0 \
  --eve /var/log/suricata/eve.json \
  --model ml/ocsvm.joblib
