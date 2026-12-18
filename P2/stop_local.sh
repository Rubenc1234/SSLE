#!/usr/bin/env bash
[ -f /tmp/ssle/pids ] && xargs -r kill < /tmp/ssle/pids 2>/dev/null
rm -f /tmp/ssle/pids
