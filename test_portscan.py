"""
Real PortScan simulation using Python sockets.
Scans localhost ports rapidly — the sniffer will pick it up as real traffic.
Run this WHILE the sniffer is running.
"""
import socket, threading, time

TARGET = "127.0.0.1"
PORT_RANGE = range(1, 1025)   # scan first 1024 ports
THREADS = 100                  # parallel threads = faster = more suspicious

print(f"Scanning {TARGET} ports {PORT_RANGE.start}-{PORT_RANGE.stop-1} with {THREADS} threads")
print("The C++ sniffer will detect this as a PortScan pattern...\n")

open_ports = []
lock = threading.Lock()

def scan_port(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.05)
        result = s.connect_ex((TARGET, port))
        s.close()
        if result == 0:
            with lock:
                open_ports.append(port)
                print(f"  [OPEN] Port {port}")
    except:
        pass

start = time.time()
threads = []
for port in PORT_RANGE:
    t = threading.Thread(target=scan_port, args=(port,))
    threads.append(t)
    t.start()
    if len(threads) >= THREADS:
        for t in threads:
            t.join()
        threads = []

for t in threads:
    t.join()

elapsed = time.time() - start
print(f"\nScan complete in {elapsed:.1f}s")
print(f"Open ports found: {open_ports}")
print(f"\nThe sniffer flushed these {int(elapsed/10)+1} flow windows to the backend.")
print("Check: http://127.0.0.1:8000/api/alerts?severity=HIGH")
