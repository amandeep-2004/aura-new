import pandas as pd
import os
import joblib

# -----------------------------
# Load data + encoder
# -----------------------------
df = pd.read_csv("data/unseen_test_data.csv")
le = joblib.load("models/label_encoder.pkl")

# Create mapping
class_map = dict(zip(le.classes_, le.transform(le.classes_)))

print("Class Mapping:")
print(class_map)

# -----------------------------
# Create folders
# -----------------------------
os.makedirs("data/mixed_samples", exist_ok=True)
os.makedirs("data/benign_samples", exist_ok=True)
os.makedirs("data/attack_samples", exist_ok=True)

# -----------------------------
# 1. MIXED SAMPLES
# -----------------------------
for i in range(1, 6):
    sample = df.sample(10, random_state=i)

    sample = sample.drop('Label', axis=1)

    sample.to_csv(f"data/mixed_samples/mixed_{i}.csv", index=False)

print(" Mixed samples created")


# -----------------------------
# 2. BENIGN SAMPLES
# -----------------------------
benign_label = class_map["BENIGN"]
benign_df = df[df['Label'] == benign_label]

for i in range(1, 6):
    sample = benign_df.sample(5, random_state=i)

    sample = sample.drop('Label', axis=1)

    sample.to_csv(f"data/benign_samples/benign_{i}.csv", index=False)

print(" Benign samples created")


# -----------------------------
# 3. IMPORTANT ATTACK CLASSES
# -----------------------------
important_classes = {
    "ddos": class_map.get("DDoS"),
    "portscan": class_map.get("PortScan"),
    "dos_hulk": class_map.get("DoS Hulk")
}

for name, label in important_classes.items():
    if label is None:
        print(f" Skipping {name} (not found in dataset)")
        continue

    class_df = df[df['Label'] == label]

    for i in range(1, 6):
        sample = class_df.sample(5, random_state=i)

        sample = sample.drop('Label', axis=1)

        sample.to_csv(f"data/attack_samples/{name}_{i}.csv", index=False)

print(" Attack samples created")