# PXECUTE (CVE-2026-97631) Zeek signatures. NOT RUN: Zeek was not installable in the build environment.
# Load with: @load-sigs ./pxecute.sig   Replace 10.10.0.0/24 with your PXE provisioning subnets.
# payload-size for ICMP is the data after the 8-byte ICMP header, so > 1000 means a message over 1008 bytes.
signature pxecute-icmp4-error-oversized {
  ip-proto == icmp
  dst-ip == 10.10.0.0/24
  header icmp[0:1] == 3,4,5,11,12
  payload-size > 1000
  event "PXECUTE CVE-2026-97631: ICMPv4 error over 1008 bytes toward PXE subnet"
}
signature pxecute-icmp4-error-large {
  ip-proto == icmp
  dst-ip == 10.10.0.0/24
  header icmp[0:1] == 3,4,5,11,12
  payload-size > 496
  event "PXECUTE CVE-2026-97631: ICMPv4 error over 504 bytes toward PXE subnet"
}
