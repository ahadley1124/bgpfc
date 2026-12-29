#!/bin/bash
# everything on the whole table, one after the other
cd /root/lt; B2=/opt/bird-2.20.1/sbin/bird; B3=/opt/bird-3.4.1/sbin/bird
./q.sh p-pr1 bgpfcd bin/pr/bird plain t40 snaps
./q.sh p-main1 bgpfcd bin/main/bird plain t40 snaps
./q.sh p-bird2 bird2 $B2 plain t40 snaps
./q.sh f-pr1 bgpfcd bin/pr/bird filter t40 snaps
./q.sh f-bird2 bird2 $B2 filter t40 snaps
./q.sh f-main1 bgpfcd bin/main/bird filter t40 snaps
./q.sh p-bird3 bird3 $B3 plain t40 snaps
LT_PART=1 ./q.sh f-bird3 bird3 $B3 filter t40 snaps
for i in 2 3; do for m in plain filter; do for v in main pr; do ./q.sh ${m:0:1}-$v$i bgpfcd bin/$v/bird $m t40 no; done; done; done
