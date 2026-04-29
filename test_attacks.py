"""
QuantumSentinel IDS - Attack Simulation Test Suite
Each attack vector uses the exact training-distribution means from train_rf.py,
guaranteeing the RF sees canonical examples and returns high-confidence labels.

CICIDS2017 feature order (80 features):
  0    Flow Duration (µs)
  1-2  Total Fwd/Bwd Packets
  3-4  Total Length of Fwd/Bwd Packets
  5-8  Fwd Packet Length Max/Min/Mean/Std
  9-12 Bwd Packet Length Max/Min/Mean/Std
  13   Flow Bytes/s
  14   Flow Packets/s
  15-18 Flow IAT Mean/Std/Max/Min
  19-23 Fwd IAT Total/Mean/Std/Max/Min
  24-28 Bwd IAT Total/Mean/Std/Max/Min
  29-32 Fwd/Bwd PSH Flags, Fwd/Bwd URG Flags
  33-34 Fwd/Bwd Header Length
  35-36 Fwd/Bwd Packets/s
  37-41 Min/Max/Mean/Std/Var Packet Length
  42-49 FIN/SYN/RST/PSH/ACK/URG/CWE/ECE Flag Counts
  50    Down/Up Ratio
  51    Average Packet Size
  52-53 Avg Fwd/Bwd Segment Size
  54-79 (zeros)
"""
import requests, time, random

API = "http://127.0.0.1:8000/api/detect"


def _vec(*values):
    """Pad to exactly 80 features."""
    lst = list(values)
    lst += [0.0] * (80 - len(lst))
    return lst[:80]


def flow(src_ip, dst_ip, dst_port, protocol,
         duration, pkt_rate, byte_rate, features):
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": random.randint(40000, 62000),
        "dst_port": dst_port,
        "protocol": protocol,
        "flow_duration": duration,
        "packet_rate": pkt_rate,
        "byte_rate": byte_rate,
        "features": features,
    }


# ── Exact training-distribution means for each attack class ──────────────────
# (matches make_synthetic_dataset() in ml_training/train_rf.py exactly)

FEAT_BENIGN = _vec(
    50000,20,15,28000,21000,         # 0-4
    1460,40,1400,200,                # 5-8
    1460,40,1400,200,                # 9-12
    1000,35,                          # 13-14
    2500,1000,50000,10,              # 15-18
    40000,2500,1000,50000,10,        # 19-23
    20000,2500,1000,50000,10,        # 24-28
    0,0,0,0,                          # 29-32
    160,120,20,15,                    # 33-36
    40,1460,1400,200,40000,          # 37-41
    1,1,0,5,18,0,0,0,               # 42-49
    0.8,1400,1400,1400,              # 50-53
)

FEAT_DOS_HULK = _vec(
    5000000,80000,400,120000000,600000,   # 0-4
    1500,1500,1500,0,                       # 5-8
    600,40,400,100,                         # 9-12
    2000000,16000,                          # 13-14
    300,100,2000,10,                        # 15-18
    4500000,300,100,2000,10,               # 19-23
    1000000,300,100,2000,10,               # 24-28
    0,0,0,0,                                # 29-32
    1600000,800,16000,8000,                # 33-36
    40,1500,1500,0,0,                      # 37-41
    1,1,0,50,80000,0,0,0,                 # 42-49  (ACK=80000)
    0.005,1500,1500,400,                   # 50-53
)

FEAT_DDOS = _vec(
    10000000,500000,2000,500000000,2000000,  # 0-4
    1000,1000,1000,0,                          # 5-8
    800,200,600,100,                           # 9-12
    50000000,50000,                            # 13-14
    20,1,200,1,                               # 15-18  (IAT Std≈0 = machine flood)
    10000000,20,1,200,1,                      # 19-23
    5000000,20,1,200,1,                       # 24-28
    0,0,0,0,                                   # 29-32
    5000000,5000000,50000,50000,              # 33-36
    40,1000,1000,0,0,                         # 37-41
    0,0,0,0,0,0,0,0,                          # 42-49  (no flags, UDP)
    0.004,1000,1000,600,                      # 50-53
)

FEAT_PORTSCAN = _vec(
    1000,1000,0,44000,0,             # 0-4
    44,40,44,2,                       # 5-8
    0,0,0,0,                          # 9-12
    44000000,1000000,                 # 13-14
    1,0.5,5,0.1,                      # 15-18
    1000,1,0.5,5,0.1,                # 19-23
    0,0,0,0,0,                        # 24-28
    0,0,0,0,                          # 29-32
    40000,0,1000000,100000,          # 33-36
    40,44,44,2,4,                    # 37-41
    0,1000,0,0,0,0,0,0,             # 42-49  (SYN=1000)
    0.0,44,44,0,                     # 50-53
)

FEAT_FTP = _vec(
    50000,200,180,24000,21600,       # 0-4
    150,40,120,30,                    # 5-8
    150,40,120,30,                    # 9-12
    91200,760,                         # 13-14
    66,30,500,10,                     # 15-18
    13200,66,30,500,10,              # 19-23
    12000,66,30,500,10,              # 24-28
    0,0,0,0,                          # 29-32
    4000,3600,760,690,               # 33-36
    40,150,120,30,900,               # 37-41
    1,200,0,0,380,0,0,0,            # 42-49  (SYN=200, ACK=380)
    0.9,120,120,120,                 # 50-53
)

FEAT_SSH = _vec(
    80000,300,290,36000,34800,       # 0-4
    200,40,120,40,                    # 5-8
    200,40,120,40,                    # 9-12
    88500,737,                         # 13-14
    100,50,800,10,                    # 15-18
    24000,100,50,800,10,             # 19-23
    23200,100,50,800,10,             # 24-28
    0,0,0,0,                          # 29-32
    6000,5800,737,710,               # 33-36
    40,200,120,40,1400,              # 37-41
    1,300,0,0,590,0,0,0,            # 42-49  (SYN=300, ACK=590)
    0.97,120,120,120,                # 50-53
)

FEAT_WEB = _vec(
    200000,500,480,750000,960000,    # 0-4
    1500,200,1500,100,               # 5-8
    1500,200,1500,100,               # 9-12
    855000,490,                        # 13-14
    400,200,3000,50,                  # 15-18
    100000,400,200,3000,50,          # 19-23
    96000,400,200,3000,50,           # 24-28
    500,480,0,0,                      # 29-32  (PSH flags fwd=500, bwd=480)
    16000,15360,490,470,             # 33-36
    200,1500,1500,100,10000,         # 37-41
    1,1,0,500,980,0,0,0,            # 42-49  (PSH=500, ACK=980)
    1.28,1500,1500,1500,             # 50-53  (down/up>1 = exfiltration)
)


ATTACKS = [
    ("PortScan",
     flow("10.0.0.99",  "10.227.123.246", random.randint(1,1024),      "TCP",
          duration=0.001, pkt_rate=1_000_000, byte_rate=44_000_000,
          features=FEAT_PORTSCAN)),

    ("DoS_Hulk",
     flow("10.0.0.88",  "192.168.1.1",    80,                           "TCP",
          duration=5.0,  pkt_rate=16000,   byte_rate=2_000_000,
          features=FEAT_DOS_HULK)),

    ("DDoS",
     flow("185.220.101.5", "10.227.123.246", random.randint(1024,65535), "UDP",
          duration=10.0, pkt_rate=50000,   byte_rate=50_000_000,
          features=FEAT_DDOS)),

    ("FTP_Patator",
     flow("10.0.0.77",  "10.227.123.246", 21,                           "TCP",
          duration=0.05, pkt_rate=760,     byte_rate=91200,
          features=FEAT_FTP)),

    ("SSH_Patator",
     flow("10.0.0.66",  "10.227.123.246", 22,                           "TCP",
          duration=0.08, pkt_rate=737,     byte_rate=88500,
          features=FEAT_SSH)),

    ("Web_Attack",
     flow("10.0.0.55",  "10.227.123.246", 80,                           "TCP",
          duration=0.2,  pkt_rate=490,     byte_rate=855000,
          features=FEAT_WEB)),
]


def send(name, payload):
    try:
        r = requests.post(API, json=payload, timeout=15)
        if r.status_code == 200:
            d = r.json()
            print(f"\n{'='*60}")
            print(f"  ATTACK  : {name}")
            print(f"  Flow    : {payload['src_ip']}:{payload['src_port']} -> "
                  f"{payload['dst_ip']}:{payload['dst_port']} [{payload['protocol']}]")
            print(f"  Severity: {d.get('severity','?'):<8}  "
                  f"Threat: {d.get('is_anomalous','?')}")
            label = d.get('predicted_label', '?')
            conf  = d.get('confidence', 0) * 100
            print(f"  RF Label: {label} ({conf:.1f}% confidence)")
            print(f"  Anomaly : {d.get('anomaly_score', 0):.4f}")
            msg = d.get('message', '')[:90]
            print(f"  Message : {msg}")
        else:
            print(f"\n[{name}] HTTP {r.status_code}: {r.text[:200]}")
    except Exception as e:
        print(f"\n[{name}] ERROR: {e}")


if __name__ == "__main__":
    print("QuantumSentinel IDS - Attack Simulation")
    print(f"Target API: {API}")
    print("Sending 6 attack-pattern flows...\n")

    for name, payload in ATTACKS:
        payload["src_port"] = random.randint(40000, 62000)
        send(name, payload)
        time.sleep(0.3)

    print(f"\n{'='*60}")
    print("Done! View results:")
    print("  All detections : http://127.0.0.1:8000/api/alerts")
    print("  Threats only   : http://127.0.0.1:8000/api/alerts?severity=HIGH")
    print("  Stats          : http://127.0.0.1:8000/api/stats")
