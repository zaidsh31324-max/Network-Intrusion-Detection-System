"""
Dataset Generator & Loader Module
Generates a representative, statistically rigorous network intrusion flow dataset
inspired by NSL-KDD and CIC-IDS benchmarks for academic training and demonstration.
"""
import os
import random
import numpy as np
import pandas as pd

def generate_nids_dataset(num_samples: int = 5000, random_seed: int = 42) -> pd.DataFrame:
    """
    Generate synthetic yet realistic network traffic flow data with distinct
    signatures for Normal traffic and various Attack types (DoS, Port Scan, Brute Force, Web Attack).
    """
    np.random.seed(random_seed)
    random.seed(random_seed)

    records = []

    # Distribution: 60% Normal, 40% Attacks
    # Attack breakdown: 45% DoS, 25% Port Scan, 15% Brute Force, 15% Web Attack
    attack_types = ['DoS', 'Port Scan', 'Brute Force', 'Web Attack']
    attack_weights = [0.45, 0.25, 0.15, 0.15]

    for _ in range(num_samples):
        is_normal = random.random() < 0.60

        if is_normal:
            label = 'Normal'
            attack_type = 'Normal'
            protocol = random.choice(['tcp', 'tcp', 'tcp', 'udp', 'udp', 'icmp'])
            service = random.choice(['http', 'http', 'https', 'dns', 'smtp', 'ftp', 'ssh', 'other'])
            flag = random.choice(['SF', 'SF', 'SF', 'SF', 'S0'])
            duration = round(float(np.random.exponential(scale=2.5)), 2)
            src_bytes = int(np.random.normal(loc=850, scale=400))
            src_bytes = max(40, src_bytes)
            dst_bytes = int(np.random.normal(loc=3500, scale=1200))
            dst_bytes = max(40, dst_bytes)
            count = int(np.random.poisson(lam=5)) + 1
            srv_count = int(count * np.random.uniform(0.7, 1.0)) + 1
            same_srv_rate = round(float(np.random.uniform(0.8, 1.0)), 2)
            diff_srv_rate = round(float(1.0 - same_srv_rate), 2)
            dst_host_count = int(np.random.randint(10, 100))
            dst_host_srv_count = int(dst_host_count * np.random.uniform(0.7, 0.95))
            dst_host_same_srv_rate = round(float(np.random.uniform(0.75, 1.0)), 2)
            dst_host_diff_srv_rate = round(float(1.0 - dst_host_same_srv_rate), 2)

        else:
            attack_type = random.choices(attack_types, weights=attack_weights, k=1)[0]
            label = 'Intrusion'

            if attack_type == 'DoS':
                # Signature: Huge connection count, tiny duration, high same_srv_rate, low dst_bytes, SYN floods (S0)
                protocol = 'tcp'
                service = random.choice(['http', 'private', 'other'])
                flag = random.choice(['S0', 'S0', 'REJ'])
                duration = round(float(np.random.uniform(0.0, 0.05)), 4)
                src_bytes = int(np.random.uniform(0, 100))
                dst_bytes = 0
                count = int(np.random.randint(200, 511))
                srv_count = int(np.random.randint(180, count))
                same_srv_rate = round(float(np.random.uniform(0.90, 1.0)), 2)
                diff_srv_rate = round(float(np.random.uniform(0.0, 0.05)), 2)
                dst_host_count = 255
                dst_host_srv_count = int(np.random.randint(200, 255))
                dst_host_same_srv_rate = round(float(np.random.uniform(0.9, 1.0)), 2)
                dst_host_diff_srv_rate = round(float(np.random.uniform(0.0, 0.05)), 2)

            elif attack_type == 'Port Scan':
                # Signature: Many destination ports probed, high diff_srv_rate, small packets, REJ/RSTO flags
                protocol = random.choice(['tcp', 'udp', 'icmp'])
                service = 'other'
                flag = random.choice(['REJ', 'RSTO', 'S0'])
                duration = round(float(np.random.uniform(0.0, 0.2)), 2)
                src_bytes = int(np.random.uniform(0, 50))
                dst_bytes = int(np.random.uniform(0, 50))
                count = int(np.random.randint(80, 300))
                srv_count = int(np.random.randint(1, 5))
                same_srv_rate = round(float(np.random.uniform(0.0, 0.1)), 2)
                diff_srv_rate = round(float(np.random.uniform(0.7, 1.0)), 2)
                dst_host_count = 255
                dst_host_srv_count = int(np.random.randint(1, 15))
                dst_host_same_srv_rate = round(float(np.random.uniform(0.0, 0.15)), 2)
                dst_host_diff_srv_rate = round(float(np.random.uniform(0.6, 0.95)), 2)

            elif attack_type == 'Brute Force':
                # Signature: SSH/FTP repeated attempts, moderate duration, moderate bytes, SF/RSTO
                protocol = 'tcp'
                service = random.choice(['ssh', 'ftp'])
                flag = random.choice(['SF', 'RSTO'])
                duration = round(float(np.random.uniform(1.0, 15.0)), 2)
                src_bytes = int(np.random.uniform(300, 1200))
                dst_bytes = int(np.random.uniform(200, 800))
                count = int(np.random.randint(20, 80))
                srv_count = count
                same_srv_rate = 1.0
                diff_srv_rate = 0.0
                dst_host_count = int(np.random.randint(50, 150))
                dst_host_srv_count = int(np.random.randint(40, dst_host_count))
                dst_host_same_srv_rate = round(float(np.random.uniform(0.8, 1.0)), 2)
                dst_host_diff_srv_rate = round(float(np.random.uniform(0.0, 0.1)), 2)

            else:  # Web Attack (SQLi, XSS, Path Traversal)
                # Signature: HTTP service, large src_bytes (payload injection), SF flag, varied response length
                protocol = 'tcp'
                service = 'http'
                flag = 'SF'
                duration = round(float(np.random.uniform(0.5, 6.0)), 2)
                src_bytes = int(np.random.uniform(2500, 12000))
                dst_bytes = int(np.random.uniform(500, 3000))
                count = int(np.random.randint(5, 30))
                srv_count = int(count * np.random.uniform(0.6, 1.0))
                same_srv_rate = round(float(np.random.uniform(0.7, 1.0)), 2)
                diff_srv_rate = round(float(np.random.uniform(0.0, 0.2)), 2)
                dst_host_count = int(np.random.randint(20, 80))
                dst_host_srv_count = int(dst_host_count * np.random.uniform(0.7, 0.95))
                dst_host_same_srv_rate = round(float(np.random.uniform(0.7, 1.0)), 2)
                dst_host_diff_srv_rate = round(float(np.random.uniform(0.0, 0.2)), 2)

        records.append({
            'duration': duration,
            'protocol_type': protocol,
            'service': service,
            'flag': flag,
            'src_bytes': src_bytes,
            'dst_bytes': dst_bytes,
            'count': count,
            'srv_count': srv_count,
            'same_srv_rate': same_srv_rate,
            'diff_srv_rate': diff_srv_rate,
            'dst_host_count': dst_host_count,
            'dst_host_srv_count': dst_host_srv_count,
            'dst_host_same_srv_rate': dst_host_same_srv_rate,
            'dst_host_diff_srv_rate': dst_host_diff_srv_rate,
            'label': label,
            'attack_type': attack_type
        })

    df = pd.DataFrame(records)
    return df


def save_datasets(output_dir: str = "data") -> None:
    """Generate and save training and sample test datasets."""
    raw_dir = os.path.join(output_dir, "raw")
    os.makedirs(raw_dir, exist_ok=True)

    # 1. Main Training Dataset (5000 flows)
    train_df = generate_nids_dataset(num_samples=5000, random_seed=42)
    train_csv_path = os.path.join(raw_dir, "network_traffic.csv")
    train_df.to_csv(train_csv_path, index=False)
    print(f"[+] Generated benchmark training dataset at: {train_csv_path} ({len(train_df)} rows)")

    # 2. Sample Batch Upload Test Dataset (50 flows for quick UI demo)
    test_df = generate_nids_dataset(num_samples=50, random_seed=123)
    # Remove ground-truth labels for the test CSV so it mimics real incoming traffic
    demo_batch_df = test_df.drop(columns=['label', 'attack_type'])
    sample_csv_path = os.path.join(output_dir, "sample_batch_test.csv")
    demo_batch_df.to_csv(sample_csv_path, index=False)
    print(f"[+] Generated sample batch test CSV at: {sample_csv_path} ({len(demo_batch_df)} rows)")


if __name__ == "__main__":
    save_datasets()
