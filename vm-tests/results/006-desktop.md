# 006: results from the desktop

Ryzen 7 5700X, WSL 2 (kernel 6.18.58.1), Ubuntu 22.04, 12 threads, 12 GB. Toolchain of `rust-toolchain.toml`; miri with nightly.
Quick checks, the two test runs at once, with four miri runs beside them. Since 2026-12-26 about 17:40 local, each test program has a network of its own (`side_by_side.py`, changed here so that the programs run as an ordinary user with CAP_NET_BIND_SERVICE).

The commits of branch `checks-2`, numbered as in the request.

c5895f6 miri-fib PASS 177s  
28a0d72 miri-fib PASS 167s  
5bcd1ba miri-fib PASS 219s  
88124a8 miri-fib PASS 217s  
c979797 miri-fib PASS 218s  
3d8a67a miri-fib PASS 221s  
c5895f6 miri-rest PASS 714s  
be3656e miri-fib PASS 214s  
5bcd1ba miri-wire PASS 539s  
1e1dccc miri-fib PASS 216s  
be3656e miri-wire PASS 569s  
3d8a67a miri-wire PASS 598s  
59aa3fa miri-fib PASS 225s  
5bcd1ba miri-rest PASS 784s  
3d8a67a miri-rest PASS 798s  
59aa3fa miri-wire PASS 582s  
cf82152 miri-fib PASS 226s  
be3656e miri-rest PASS 800s  
cf82152 miri-wire PASS 585s  
3d8a67a miri-rtr PASS 1191s  
9a977da miri-fib PASS 220s  
59aa3fa miri-rest PASS 779s  
5bcd1ba miri-rtr PASS 1332s  
f283403 miri-fib PASS 190s  
cf82152 miri-rest PASS 747s  
be3656e miri-rtr PASS 1261s  
633ecf2 miri-rest PASS 725s  
59aa3fa miri-rtr PASS 1142s  
9a977da miri-rest PASS 659s  
cf82152 miri-rtr PASS 1032s  
f283403 miri-rest PASS 676s  
06f1f38 miri-fib PASS 127s  
f8156f7 miri-bfd PASS 156s  
7eef1e4 quick PASS 122s  
6c4caf5 quick PASS 96s  
f8156f7 miri-rtr PASS 600s  
