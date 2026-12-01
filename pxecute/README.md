# PXECUTE (CVE-2026-97631) detections

Network only. The bug runs in pre-boot firmware, so there is no OS process, file, registry or Sysmon/ETW event to catch.

| File                                   | Engine | Status                                                                                                                        |
| -------------------------------------- | ------ | ----------------------------------------------------------------------------------------------------------------------------- |
| pxecute.rules                          | Surica | Tested: `suricata -T` loads 8 of 8 rules; replayed a synthetic pcap (sizes 36, 504, 505, 556, 1008, 1009, 1400 bytes; types3, |
|                                        | ta 7   | 8, 11, 12; IPv4 fragments; ICMPv6 types 1 to 4; IPv6 fragments). Every case alerted or stayed silent as intended.             |
| pxecute_zeek_conn_icmp_error_large.yml | Sigma  | `sigma convert -t splunk` succeeds. Not tested against real Zeek logs.                                                        |
|                                        | (Zeek  |                                                                                                                               |
|                                        | conn)  |                                                                                                                               |
| pxecute.sig                            | Zeek   | Not run. Zeek was not installable in the build environment.                                                                   |
|                                        | signat |                                                                                                                               |
|                                        | ure    |                                                                                                                               |

Set `PXE_NET` (Suricata) or the CIDR (Sigma, Zeek) to your provisioning subnets.

Thresholds come from the pre-fix copy loop in `NetworkPkg/UefiPxeBcDxe/PxeBcSupport.c`:
an unfragmented ICMP error message (header plus data) longer than 1008 bytes overflows the 504-byte `Mode.IcmpError` field.
Fragmented ICMP can overflow at smaller sizes, so the fragment rules matter more than the size rules.
ICMPv6 Packet Too Big (type 2) is consumed by Ip6Dxe in EDK II reference code and does not reach the PXE handler, so it is left out to avoid IPv6 path MTU discovery noise.
