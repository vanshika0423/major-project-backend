"""Print a formatted table of all threat detections from the API."""
import requests

r = requests.get("http://127.0.0.1:8000/api/alerts?threats_only=true&page_size=20", timeout=15)
data = r.json()
print(f"\nTotal threats in DB: {data['total']}\n")

hdr = f"{'ID':<8} {'Time (UTC)':<20} {'Label':<28} {'Conf':>6}  {'Severity':<10} {'Src IP':<18} {'Dst'}"
print(hdr)
print("-" * len(hdr))
for a in data["items"]:
    t     = a["created_at"][:19].replace("T", " ")
    label = (a["predicted_label"] or "-")[:27]
    conf  = f"{a['confidence']*100:.0f}%"
    dst   = f"{a['dst_ip']}:{a['dst_port']}"
    print(f"{a['id']:<8} {t:<20} {label:<28} {conf:>6}  {a['severity']:<10} {a['src_ip']:<18} {dst}")
