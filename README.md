# Project 4 - Packet Capture and Analysis

- Name: Rylee Hilde
- Email: ryleehilde@u.boisestate.edu
- Class: 425-001

## Known Bugs or Issues

There are no know bugs or issues

## Usage Notes

Please note that the p4-captures are unzipped in the root of the repository as is so they are in a folder named `p4-captures`, so make sure that when using this project on the captures that you are referencing the folder before the capture filename.

## Experience   

My experience with this project was quite smooth.

## Wireshark

The table compares `myapp -s` with Wireshark's TCP and UDP Conversations for
`p4-captures/day-in-the-life.pcap`. Each row totals both directions and uses
Ethernet frame lengths.

| Protocol | Endpoints | myapp packets | myapp bytes | Wireshark packets | Wireshark bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| UDP | `0.0.0.0:68` ↔ `255.255.255.255:67` | 2 | 684 | 2 | 684 |
| UDP | `68.85.2.1:67` ↔ `255.255.255.255:68` | 2 | 684 | 2 | 684 |
| UDP | `68.85.2.101:51334` ↔ `68.87.71.226:53` | 2 | 164 | 2 | 164 |
| TCP | `68.85.2.101:49152` ↔ `64.233.169.105:80` | 13 | 4403 | 13 | 4403 |
| UDP | `68.85.2.101:41337` ↔ `64.233.169.105:33434` | 1 | 82 | 1 | 82 |

All five flow totals agreed. The initial Wireshark view treated frame 15's TCP
checksum as unverified because TCP checksum validation was off. Enabling it in
Wireshark confirmed the application's `cksum=bad`. Both flow summaries count
frame 15 because it appears in the capture.

- **DHCP (frames 1–4).** The client uses `0.0.0.0` for its Discover (frame 1)
  and Request (frame 3) because it has yet to configure an IPv4 address. It
  broadcasts to `255.255.255.255` so a DHCP server on the local network can
  receive the messages. The server broadcasts its Offer (frame 2) and ACK
  (frame 4) from `68.85.2.1`.
- **ARP (frames 6 and 7).** Frame 6 contains a 14-byte Ethernet header and a
  28-byte ARP message. It was captured without Ethernet padding. Frame 7
  includes 18 bytes of padding, bringing it to 60 bytes in the capture.
  Including the 4-byte frame check sequence gives the 64-byte Ethernet minimum.
- **Bad TCP checksum (frame 15).** The receiver discarded frame 15. After the
  next segment arrived in frame 16, the receiver sent a duplicate ACK with a
  SACK block in frame 17, showing that it still needed the bytes from frame 15.
  The sender retransmitted those bytes in frame 18, and the receiver
  acknowledged both segments in frame 19.
- **ICMP Time Exceeded (frame 24).** Frame 23 was a UDP probe sent with a TTL
  of 1. The router at `68.85.2.1` decremented the TTL to zero, dropped the
  probe, and returned ICMP Time Exceeded (type 11, code 0) in frame 24.

## AI notice

As AI is encouraged in this class with no restrictions, AI was used to implement lab.c, lab.h, main.c, lab-test.c and a large portion of the wireshark analysis.