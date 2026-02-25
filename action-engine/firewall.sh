set -euo pipefail

sudo nft list table inet homeguard >/dev/null 2>&1 && \
sudo nft delete table inet homeguard

sudo nft -f - <<'NFT'
add table inet homeguard

add set inet homeguard blocked_ipv4 { type ipv4_addr; flags interval; }

add chain inet homeguard forward { type filter hook forward priority 0; policy accept; }
add chain inet homeguard input   { type filter hook input priority 0; policy accept; }

add rule inet homeguard forward ip saddr @blocked_ipv4 drop
add rule inet homeguard forward ip daddr @blocked_ipv4 drop

add rule inet homeguard input ip saddr @blocked_ipv4 drop
NFT

echo "[OK] nftables homeguard table ready"
