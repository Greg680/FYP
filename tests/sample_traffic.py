"""Generates fake Zeek conn.log lines for tests and the detector comparison."""
import random
import uuid
FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto",
          "orig_bytes", "resp_bytes", "conn_state"]
HEADER = "#fields\t" + "\t".join(FIELDS) + "\n"
SITES = ["1.1.1.1", "142.250.180.14", "151.101.1.69", "104.16.132.229"]

def line(ts, dst, port, out, inn, state, src="10.10.10.20"):
    return "\t".join(map(str, [f"{ts:.3f}", uuid.uuid4().hex[:12], src, 40000, dst,
                               port, "tcp", out, inn, state])) + "\n"


def normal(start, minutes):
    """DNS lookups and web requests every 2-12 seconds."""
    out, t = [], start
    while t < start + minutes * 60:
        if random.random() < 0.4:
            out.append(line(t, "1.1.1.1", 53, 40, 120, "SF"))
        else:
            out.append(line(t, random.choice(SITES), 443, random.randint(500, 3000),
                            random.randint(5000, 200000), "SF"))
        t += random.uniform(2, 12)
    return out


def scan(start, ports=1000):
    """Like `nmap -sT`: one rejected connection per port in a few seconds."""
    return [line(start + i * 0.005, "10.10.10.1", p, 0, 0, "REJ")
            for i, p in enumerate(range(1, ports + 1))]
