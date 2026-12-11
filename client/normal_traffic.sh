#!/usr/bin/env bash
#Generates a regular users traffic such as DNS lookups and web requests randomly.
#Run on the client vm to create a baseline for the detcetor to learn from
#commad in bash: client/normal_traffic.sh
SITES=(https://www.nci.ie https://www.wikipedia.org https://github.com https://www.rte.ie https://example.com)
NAMES=(google.com nci.ie wikipedia.org github.com rte.ie microsoft.com)

while true; do
  if (( RANDOM % 10 < 4 )); then
    dig +short "${NAMES[RANDOM % ${#NAMES[@]}]}" >/dev/null
    echo "$(date +%T) dns"
  else
    url="${SITES[RANDOM % ${#SITES[@]}]}"
    curl -s -o /dev/null --max-time 10 "$url"
    echo "$(date +%T) web $url"
  fi
  sleep $(( RANDOM % 10 + 2 ))
done
