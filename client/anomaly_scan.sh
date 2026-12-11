#!/usr/bin/env bash
# Anomaly scenario - 1: a TCP connect scan of the first 1000 ports on the gateway
# Similar behaiviour to what a compromised device would show when it tries to map the network. (ONLY RUN IN VM NETWORK)
TARGET="${1:-10.10.10.1}"
echo "$(date +%T) scanning $TARGET ports 1-1000"
nmap -sT -Pn -T4 -p 1-1000 "$TARGET"
echo "$(date +%T) scan finished"
