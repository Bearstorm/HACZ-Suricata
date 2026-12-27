import struct
import socket
import time

def checksum(data):
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack(
        '!%dH' % (len(data)//2), data))
    while s >> 16:
        s = (s & 65535) + (s >> 16)
    return (~s) & 65535

payload = b'HACZE_SCUTELIS_SELFTEST'
udp = struct.pack('!HHHH', 12345, 9999,
                  8 + len(payload), 0)

ip = struct.pack(
    '!BBHHHBBH4s4s',
    0x45, 0, 20 + len(udp) + len(payload),
    1, 0, 64, 17, 0,
    socket.inet_aton('192.0.2.10'),
    socket.inet_aton('192.0.2.20'))

ip = ip[:10] + struct.pack(
    '!H', checksum(ip)) + ip[12:]

eth = bytes.fromhex(
    '0200000000020200000000010800')

packet = eth + ip + udp + payload

with open('/tmp/hacze-scutelis-test.pcap', 'wb') as f:
    f.write(struct.pack(
        '<IHHIIII', 0xa1b2c3d4,
        2, 4, 0, 0, 65535, 1))
    f.write(struct.pack(
        '<IIII', int(time.time()),
        0, len(packet), len(packet)))
    f.write(packet)
