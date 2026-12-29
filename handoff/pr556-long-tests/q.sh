#!/bin/bash
# q.sh NAME KIND BIN MODE DATA SNAPS: one run after the other, by a lock
cd /root/lt; exec 9>q.lock; flock 9
rm -rf runs/$1; mkdir -p runs/$1; [ -n "$HOLD" ] && touch runs/$1/hold
timeout 14000 ip netns exec peers ./lt run $2 $3 $4 data/$5 runs/$1 $6 > log/$1.txt 2>&1 9>&-; echo "exit $?" >> log/$1.txt
sleep 1; pkill -f "runs/$1/ctl"; pkill -x stayrtr
while pgrep -x 'bird|stayrtr' >/dev/null; do sleep 1; done
