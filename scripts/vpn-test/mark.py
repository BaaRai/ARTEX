"""Send one UDP packet past the firewall, straight to a network device.

Usage: mark.py DEVICE SOURCE DESTINATION NUMBER (the source port). The capture
must show it, or an empty capture proves nothing.
"""
import socket
import struct
import sys

device, source, destination, number = sys.argv[1:]
udp = struct.pack("!HHHH", int(number), 9, 8, 0)
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                 socket.inet_aton(source), socket.inet_aton(destination))
total = sum(struct.unpack("!10H", ip))
total = (total & 0xFFFF) + (total >> 16)
total = (total & 0xFFFF) + (total >> 16)
ip = ip[:10] + struct.pack("!H", ~total & 0xFFFF) + ip[12:]
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as s:
    s.bind((device, 0))
    s.send(b"\xff" * 6 + s.getsockname()[4] + b"\x08\x00" + ip + udp)
