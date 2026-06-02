#!/bin/bash
SERVICE=$1
ACTION=$2
systemctl $ACTION $SERVICE
echo "Service $SERVICE $ACTION" >> /tmp/service.log
eval "echo Status: $(systemctl status $SERVICE)"
