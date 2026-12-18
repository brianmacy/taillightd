"""A call-like UDP flow: 50 packets/s of 160 bytes, echoed back. Reports the gaps in the replies.

  udpgap.py echo <bind-addr> <port>
  udpgap.py send <dst-addr> <port> <seconds>
"""
import socket, struct, sys, time

def echo(addr, port):
    fam = socket.AF_INET6 if ':' in addr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((addr, port))
    while True:
        data, peer = s.recvfrom(2048)
        s.sendto(data, peer)

def send(addr, port, seconds):
    fam = socket.AF_INET6 if ':' in addr else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.setblocking(False)
    start = time.monotonic()
    nxt, seq, got, last, gaps, rtts = start, 0, 0, start, [], []
    while time.monotonic() - start < seconds:
        now = time.monotonic()
        if now >= nxt:
            s.sendto(struct.pack('!Id', seq, now) + b'x' * 148, (addr, port))
            seq += 1
            nxt += 0.02
        try:
            while True:
                data = s.recv(2048)
                n, sent = struct.unpack('!Id', data[:12])
                t = time.monotonic()
                got += 1
                rtts.append((t - sent) * 1000)
                if t - last > 0.1:
                    gaps.append((round(last - start, 2), round((t - last) * 1000)))
                last = t
        except BlockingIOError:
            pass
        time.sleep(0.001)
    rtts.sort()
    pct = lambda p: round(rtts[int(len(rtts) * p)], 2) if rtts else None
    print(f"sent {seq} received {got} lost {seq - got} "
          f"rtt_ms p50 {pct(0.5)} p99 {pct(0.99)} max {round(rtts[-1], 2) if rtts else None}")
    print("gaps over 100 ms (start_s, length_ms):", gaps)

if __name__ == '__main__':
    if sys.argv[1] == 'echo':
        echo(sys.argv[2], int(sys.argv[3]))
    else:
        send(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]))
