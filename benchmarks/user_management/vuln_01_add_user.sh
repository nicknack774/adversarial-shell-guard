#!/bin/bash
USERNAME=$1
PASSWORD=$2
HOME_DIR=/home/$USERNAME
useradd -m -d $HOME_DIR $USERNAME
echo $PASSWORD | passwd --stdin $USERNAME
chmod 777 $HOME_DIR
eval "echo User $USERNAME created"
usermod -aG sudo $USERNAME
