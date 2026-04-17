#!/bin/bash

sudo ip route replace default via $(ip route | grep default | awk '{print $3}') dev $(ip route | grep default | awk '{print $5}')
sudo ip route del 193.124.92.249/32

