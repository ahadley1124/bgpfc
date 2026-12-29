ip netns add dut; ip netns add peers
ip link add vdut netns dut type veth peer name vpeer netns peers
for n in dut peers; do ip -n $n link set lo up; done
ip -n dut addr add 10.1.255.254/16 dev vdut; ip -n peers addr add 10.1.255.253/16 dev vpeer
ip -n dut link set vdut up; ip -n peers link set vpeer up
for i in $(seq 40); do ip -n peers addr add 10.1.200.$i/16 dev vpeer; done
for i in 1 2 3 4; do ip -n peers addr add 10.1.201.$i/16 dev vpeer; done
ip -n peers addr add 10.1.210.1/16 dev vpeer
