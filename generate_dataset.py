"""
SENTINEL-X AI - Step 1: Generate the SIMULATED network traffic dataset.

IMPORTANT: Everything produced here is SIMULATED data. It is NOT real network
traffic and NOT real military data. It only imitates the *style* of flow
records found in public datasets such as CICIDS2017, so that the ML pipeline
can be demonstrated without a large download.

Run:  python generate_dataset.py
Output: network_traffic_data.csv
"""
import numpy as np
import pandas as pd

SEED = 42                       # fixed seed -> same data every run
rng = np.random.default_rng(SEED)

N_TOTAL = 8000
CLASS_SHARE = {"Normal": 0.70, "DoS": 0.12, "PortScan": 0.10, "BruteForce": 0.08}
COMMON_PORTS = [80, 443, 53, 22, 21, 25, 8080, 3389, 123, 110, 143, 993]


def build_flows(label, n):
    """Create n simulated flow records for one traffic class."""
    if label == "Normal":
        port = rng.choice(COMMON_PORTS, n, p=[.28, .34, .14, .04, .02, .03, .04, .02, .03, .02, .02, .02])
        proto = rng.choice(["TCP", "UDP", "ICMP"], n, p=[.70, .28, .02])
        duration = rng.lognormal(mean=13.0, sigma=1.5, size=n)          # microseconds
        fwd_p = rng.poisson(10, n) + 1
        bwd_p = rng.poisson(12, n) + 1
        bpp_f = rng.lognormal(5.0, 0.8, n)                               # bytes per packet
        bpp_b = rng.lognormal(5.8, 0.9, n)
        # ~3% of normal flows are big legitimate transfers (e.g. backups) -> look unusual
        big = rng.random(n) < 0.03
        fwd_p[big] *= 15
        bwd_p[big] *= 25
        duration[big] *= 5
    elif label == "DoS":
        port = rng.choice([80, 443, 8080], n, p=[.6, .3, .1])
        proto = rng.choice(["TCP", "UDP"], n, p=[.85, .15])
        duration = rng.lognormal(mean=11.0, sigma=1.2, size=n)
        fwd_p = rng.poisson(120, n) + 20
        bwd_p = rng.poisson(2, n)
        bpp_f = rng.lognormal(4.4, 0.5, n)
        bpp_b = rng.lognormal(4.2, 0.5, n)
        slow = rng.random(n) < 0.15                                      # "slow" DoS overlaps with normal
        fwd_p[slow] = rng.poisson(14, slow.sum()) + 3
        duration[slow] = rng.lognormal(14.5, 0.8, slow.sum())
        bwd_p[slow] = rng.poisson(4, slow.sum()) + 1
    elif label == "PortScan":
        port = rng.integers(1, 65535, n)                                 # many different ports
        proto = rng.choice(["TCP", "UDP"], n, p=[.92, .08])
        duration = rng.lognormal(mean=6.5, sigma=1.0, size=n)
        fwd_p = rng.integers(1, 4, n)
        bwd_p = rng.integers(0, 2, n)
        bpp_f = rng.normal(58, 8, n).clip(40, 90)
        bpp_b = rng.normal(55, 8, n).clip(0, 90)
    else:  # BruteForce
        port = rng.choice([22, 21, 3389], n, p=[.6, .25, .15])
        proto = np.array(["TCP"] * n)
        duration = rng.lognormal(mean=14.3, sigma=0.5, size=n)
        fwd_p = rng.poisson(18, n) + 6
        bwd_p = rng.poisson(16, n) + 5
        bpp_f = rng.lognormal(4.9, 0.4, n)
        bpp_b = rng.lognormal(4.7, 0.4, n)

    duration = np.maximum(duration, 50)
    fwd_bytes = np.round(fwd_p * bpp_f)
    bwd_bytes = np.round(bwd_p * bpp_b)
    total_p = fwd_p + bwd_p
    total_b = fwd_bytes + bwd_bytes
    seconds = duration / 1e6

    df = pd.DataFrame({
        "Destination_Port": port,
        "Protocol": proto,
        "Flow_Duration": np.round(duration),
        "Total_Fwd_Packets": fwd_p,
        "Total_Bwd_Packets": bwd_p,
        "Total_Fwd_Bytes": fwd_bytes,
        "Total_Bwd_Bytes": bwd_bytes,
        "Flow_Bytes_per_s": total_b / seconds,
        "Flow_Packets_per_s": total_p / seconds,
        "Packet_Length_Mean": total_b / total_p,
        "Packet_Length_Std": (total_b / total_p) * rng.uniform(0.2, 1.2, n),
        "Flow_IAT_Mean": duration / np.maximum(total_p - 1, 1) * rng.uniform(0.8, 1.2, n),
        "Label": label,
    })
    return df


parts = []
for lab, share in CLASS_SHARE.items():
    parts.append(build_flows(lab, int(N_TOTAL * share)))
data = pd.concat(parts, ignore_index=True)

# Shuffle and add an identifier column (identifiers must NOT be used as model features)
data = data.sample(frac=1, random_state=SEED).reset_index(drop=True)
data.insert(0, "Flow_ID", [f"SIM-{i:05d}" for i in range(len(data))])

# Add a few realistic "dirty data" problems so preprocessing has something to fix
dirty = rng.choice(len(data), 40, replace=False)
data.loc[dirty[:15], "Flow_Bytes_per_s"] = np.nan          # missing values
data.loc[dirty[15:25], "Flow_Packets_per_s"] = np.inf      # infinite values (division by zero in real tools)
data.loc[dirty[25:30], "Packet_Length_Mean"] = -1.0        # invalid negative values
dups = data.sample(25, random_state=SEED).copy()           # duplicate records (new IDs would normally differ,
data = pd.concat([data, dups], ignore_index=True)          # here we copy the full row, ID included)

data.to_csv("network_traffic_data.csv", index=False)
print("SIMULATED dataset saved: network_traffic_data.csv")
print("Shape:", data.shape)
print(data["Label"].value_counts())
