#!/usr/bin/env bash
# Configures an ubuntu server VM as the monitoring gateway:
# 1. static IP on the LAN adapter      
# 2. routing
# 3. nftables firewall and NAT     
# 4. Zeek running as a service on the LAN
# run: sudo bash gateway/setup_gateway.sh
set -euo pipefail

WAN_IF="${WAN_IF:-enp0s3}"
LAN_IF="${LAN_IF:-enp0s8}"
LAN_ADDR="${LAN_ADDR:-10.10.10.1/24}"
ZEEK_DIR=/var/log/fyp-zeek
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"

[[ $EUID -eq 0 ]] || { echo "Run with sudo"; exit 1; }
for i in "$WAN_IF" "$LAN_IF"; do
  ip link show "$i" >/dev/null 2>&1 || { echo "Interface $i not found (check 'ip a')"; exit 1; }
done

echo "== 1. Static LAN address $LAN_ADDR on $LAN_IF"
cat > /etc/netplan/60-fyp-lan.yaml <<EOF
network:
  version: 2
  ethernets:
    $LAN_IF:
      dhcp4: false
      addresses: [$LAN_ADDR]
EOF
chmod 600 /etc/netplan/60-fyp-lan.yaml
netplan apply

echo "== 2. Enable IP forwarding"
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/60-fyp-forward.conf
sysctl -p /etc/sysctl.d/60-fyp-forward.conf

echo "== 3. Firewall and NAT (nftables)"
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y nftables curl gnupg python3-venv
sed -e "s/\"enp0s3\"/\"$WAN_IF\"/" -e "s/\"enp0s8\"/\"$LAN_IF\"/" \
    "$REPO_DIR/gateway/nftables.conf" > /etc/nftables.conf
systemctl enable --now nftables
nft -f /etc/nftables.conf

echo "== 4. Zeek (official openSUSE build service packages)"
if [[ ! -x /opt/zeek/bin/zeek ]]; then
  echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' \
    > /etc/apt/sources.list.d/security-zeek.list
  curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key \
    | gpg --dearmor > /etc/apt/trusted.gpg.d/security_zeek.gpg
  apt-get update -y
  #Zeek has a dependency for posfix, i found questions it asks this skips it (interuptions)
  DEBIAN_FRONTEND=noninteractive apt-get install -y zeek-lts
fi

mkdir -p "$ZEEK_DIR"
cat > /etc/systemd/system/fyp-zeek.service <<EOF
[Unit]
Description=Zeek traffic monitor on the FYP LAN ($LAN_IF)
After=network-online.target

[Service]
WorkingDirectory=$ZEEK_DIR
# -C: ignore checksum errors caused by VirtualBox checksum offloading
ExecStart=/opt/zeek/bin/zeek -C -i $LAN_IF
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now fyp-zeek

echo
echo "Done. Checks:"
echo "ip -4 addr show $LAN_IF -> should show $LAN_ADDR"
echo "sudo nft list ruleset -> fyp_filter and fyp_nat tables"
echo "systemctl status fyp-zeek -> active (running)"
echo "ls $ZEEK_DIR -> conn.log appears once a client sends traffic"
