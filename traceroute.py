import socket
import struct
import time
import os
import argparse

def checksum(data):
    if len(data) % 2 == 1:
        data += b'\x00'
    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        total += word
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF

def create_icmp_packet(ident, seq):
    payload = b'CS/ECE-356: ping payload for nl212!'
    header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    packet_checksum = checksum(header + payload)
    header = struct.pack(
        "!BBHHH",
        8,
        0,
        packet_checksum,
        ident,
        seq
    )
    return header + payload


def traceroute(host):
    destination_ip = socket.gethostbyname(host)
    ident = os.getpid() & 0xFFFF
    sock = socket.socket(
        socket.AF_INET,
        socket.SOCK_RAW,
        socket.IPPROTO_ICMP
    )
    sock.settimeout(2)
    try:
        ttl = 1
        seq = 1
        sock.setsockopt(
            socket.IPPROTO_IP,
            socket.IP_TTL,
            ttl
        )
        packet = create_icmp_packet(ident, seq)
        start_time = time.monotonic()
        sock.sendto(packet, (destination_ip, 0))
        response, address = sock.recvfrom(1024)
        rtt = (time.monotonic() - start_time) * 1000
        print(f"Response from {address[0]}")
        print(f"RTT: {rtt:.2f} ms")
    except socket.timeout:
        print("Request timed out")
    finally:
        sock.close()

parser = argparse.ArgumentParser()

parser.add_argument(
    "host",
    help="Hostname or IP address to trace"
)

args = parser.parse_args()

traceroute(args.host)