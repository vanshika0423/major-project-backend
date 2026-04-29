"""
DoS simulation — floods the local backend with rapid HTTP requests.
Generates a high packets/sec, high bytes/sec flow that looks like DoS Hulk.
The sniffer captures it as real network traffic.
"""
import requests, threading, time

TARGET = "http://127.0.0.1:8000/docs"
DURATION = 15      # seconds
THREADS  = 50      # concurrent threads
counter  = {"ok": 0, "fail": 0}
lock     = threading.Lock()
stop_flag = threading.Event()

def flood():
    while not stop_flag.is_set():
        try:
            requests.get(TARGET, timeout=1)
            with lock:
                counter["ok"] += 1
        except:
            with lock:
                counter["fail"] += 1

print(f"Starting HTTP flood: {THREADS} threads × {DURATION}s → {TARGET}")
print("Watch the sniffer window — packet rate will spike!\n")

threads = [threading.Thread(target=flood, daemon=True) for _ in range(THREADS)]
for t in threads:
    t.start()

for i in range(DURATION):
    time.sleep(1)
    with lock:
        print(f"  t={i+1:2d}s  requests sent: {counter['ok']:,}  failed: {counter['fail']}")

stop_flag.set()

print(f"\nFlood complete. Total requests: {counter['ok']:,}")
print("The sniffer captured this as a high-rate TCP flow to port 8000.")
print("Check results: http://127.0.0.1:8000/api/alerts")
