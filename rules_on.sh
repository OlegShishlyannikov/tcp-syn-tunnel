#!/bin/bash

sudo ip route add 193.124.92.249/32 via $(ip route | grep '^default' | head -1 | awk '{print $3}') dev $(ip route | grep '^default' | head -1 | awk '{print $5}')
sudo ip route replace default dev $(ip -o link show type tun | awk -F': ' '{print $2}' | tail -1)
