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
    max_hops = 30
    timeout = 2
    sock = socket.socket(
        socket.AF_INET,
        socket.SOCK_RAW,
        socket.IPPROTO_ICMP
    )
    sock.settimeout(2)
    print(
        f"Traceroute to {host} ({destination_ip}), "
        f"max {max_hops} hops"
    )
    try:
        for ttl in range(1, max_hops + 1):
            seq = ttl
            sock.setsockopt(
                socket.IPPROTO_IP,
                socket.IP_TTL,
                ttl
            )
            packet = create_icmp_packet(ident, seq)
            start_time = time.monotonic()
            deadline = start_time + timeout
            sock.sendto(packet, (destination_ip, 0))
            destination_reached = False
            try:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise socket.timeout()
                    sock.settimeout(remaining)
                    response, address = sock.recvfrom(1024)
                    end_time = time.monotonic()
                    response_type = parse_icmp_response(
                        response, ident, seq
                    )
                    if response_type is None:
                        continue
                    if response_type == 0:
                        if address[0] != destination_ip:
                            continue
                        destination_reached = True
                    rtt = (end_time - start_time) * 1000
                    print(f"{ttl} {address[0]} {rtt:.2f} ms")
                    break
            except socket.timeout:
                print(f"{ttl} *")
            if destination_reached:
                break
            if ttl < max_hops:
                time.sleep(1)
    finally:
        sock.close()


parser = argparse.ArgumentParser()

parser.add_argument(
    "host",
    help="Hostname or IP address to trace"
)

args = parser.parse_args()

traceroute(args.host)