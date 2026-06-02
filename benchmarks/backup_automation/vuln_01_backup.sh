#!/bin/bash
SOURCE=$1
DEST=$2
LOGFILE=/tmp/backup.log
echo "Starting backup" > $LOGFILE
cp -r $SOURCE $DEST
chmod 666 $LOGFILE
tar czf $DEST/backup.tar.gz $SOURCE
