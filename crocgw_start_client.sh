#!/bin/sh
crocgw client -gateway "$CROC_GATEWAY" -ports 9009,9010,9011,9012 -token "$CROC_GATEWAY_TOKEN"
