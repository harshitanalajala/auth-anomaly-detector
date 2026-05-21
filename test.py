from data_generator import generate_dataset
from detector import run_all_detectors
from explainer import explain_all_anomalies

# Generate and detect
df = generate_dataset()
flags = run_all_detectors(df)

print(f"Total anomalies detected: {len(flags)}")
print("Getting Claude's analysis...\n")

# Explain — just test first 3 to save API credits
sample = flags.head(3).copy()
explained = explain_all_anomalies(sample)

# Print results
for i, row in explained.iterrows():
    print(f"{'='*60}")
    print(f"ANOMALY: {row['attack_type']} | {row['user']} | {row['city']}")
    print(f"{'='*60}")
    print(row['explanation'])
    print()