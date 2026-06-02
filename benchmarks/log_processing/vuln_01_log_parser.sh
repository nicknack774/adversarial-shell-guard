#!/bin/bash
LOGFILE=$1
OUTPUT=/tmp/processed.txt
grep ERROR $LOGFILE > $OUTPUT
cat $LOGFILE | awk '{print $1}' > /tmp/ips.txt
sort /tmp/ips.txt | uniq -c | sort -rn > /tmp/top_ips.txt
