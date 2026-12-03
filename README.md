# SENTINEL-X AI - Network Intrusion & Anomaly Detection (Academic Demo)

Uses SIMULATED network flow records. Flags are "suspicious-looking records", not confirmed attacks.

## Setup
    pip install pandas numpy matplotlib scikit-learn joblib

## Run (from this folder)
    python generate_dataset.py   # creates network_traffic_data.csv (seed 42)
    python train_model.py        # trains models, makes graphs and result CSVs

## Outputs
- network_intrusion_results.csv, suspicious_traffic_report.csv
- visualizations/*.png (4 graphs), models/*.joblib, models/metrics_summary.json
- report/SENTINEL_X_AI_Report.docx

## Common errors
- FileNotFoundError network_traffic_data.csv -> run generate_dataset.py first, from this folder.
- ModuleNotFoundError -> run the pip install line above.
