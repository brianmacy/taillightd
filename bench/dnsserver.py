"""A name server for the bench's "internet": answers every A query with 192.0.2.1.

  dnsserver.py <bind-addr>
"""
import socket, struct, sys

def answer(query):
    # The question ends after its name (labels up to a zero byte), then type and class.
    end = query.index(b'\0', 12) + 5
    header = query[:2] + struct.pack('!HHHHH', 0x8180, 1, 1, 0, 0)
    record = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + bytes([192, 0, 2, 1])
    return header + query[12:end] + record

def main(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((addr, 53))
    while True:
        query, peer = s.recvfrom(512)
        if len(query) > 12:
            s.sendto(answer(query), peer)

if __name__ == '__main__':
    main(sys.argv[1])
