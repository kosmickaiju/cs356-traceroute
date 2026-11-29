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


def parse_icmp_response(response, ident, seq):
    if len(response) < 20:
        return None
    ip_header_length = (response[0] & 0x0F) * 4
    icmp_header = response[
        ip_header_length:ip_header_length + 8
    ]
    if len(icmp_header) < 8:
        return None
    icmp_type, icmp_code, icmp_checksum, \
        reply_ident, reply_seq = struct.unpack(
            "!BBHHH", icmp_header
        )
    if icmp_type == 0 and icmp_code == 0:
        if reply_ident == ident and reply_seq == seq:
            return 0
    elif icmp_type == 11 and icmp_code == 0:
        inner_ip_start = ip_header_length + 8
        inner_ip = response[inner_ip_start:]
        if len(inner_ip) < 20:
            return None
        inner_ip_length = (inner_ip[0] & 0x0F) * 4
        if inner_ip[9] != socket.IPPROTO_ICMP:
            return None
        inner_icmp = inner_ip[
            inner_ip_length:inner_ip_length + 8
        ]
        if len(inner_icmp) < 8:
            return None
        original_type, original_code, original_checksum, \
            original_ident, original_seq = struct.unpack(
                "!BBHHH", inner_icmp
            )
        if (
            original_type == 8
            and original_code == 0
            and original_ident == ident
            and original_seq == seq
        ):
            return 11
    return None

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
        response_type = parse_icmp_response(
            response, ident, seq
        )
        print(f"Response from {address[0]}")
        print(f"RTT: {rtt:.2f} ms")
        print(f"Validated ICMP type: {response_type}")
        if response_type == 11:
            print("Valid Time Exceeded message!")
        elif response_type == 0:
            print("Valid Echo Reply!")
        else:
            print("Unrelated or invalid response")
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