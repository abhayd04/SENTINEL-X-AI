"""
SENTINEL-X AI - Step 2: Preprocess, train Random Forest + Isolation Forest,
make predictions, draw graphs and export CSV files.

Academic demonstration only. The data is SIMULATED. Flags mean "unusual /
suspicious-looking records", NOT confirmed cyberattacks.

Run:  python generate_dataset.py   (once)
      python train_model.py
"""
import os
import json
import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")            # draw to files; works without a screen
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import (accuracy_score, classification_report,
                             confusion_matrix, precision_score, recall_score, f1_score)

SEED = 42
np.random.seed(SEED)
for folder in ("visualizations", "models"):
    os.makedirs(folder, exist_ok=True)

# ------------------------------------------------------------------
# 1. LOAD
# ------------------------------------------------------------------
df = pd.read_csv("network_traffic_data.csv")
print("1. Loaded:", df.shape)

# ------------------------------------------------------------------
# 2. QUALITY CHECKS
# ------------------------------------------------------------------
num_cols = ["Flow_Bytes_per_s", "Flow_Packets_per_s", "Packet_Length_Mean"]
print("   Missing values per column (non-zero only):")
print(df.isna().sum()[df.isna().sum() > 0].to_string())
print("   Infinite values:", int(np.isinf(df[num_cols]).sum().sum()))
print("   Negative Packet_Length_Mean:", int((df["Packet_Length_Mean"] < 0).sum()))
print("   Duplicate rows:", int(df.duplicated().sum()))

# ------------------------------------------------------------------
# 3. CLEANING  (simple rule: remove bad rows; no guessing of values)
# ------------------------------------------------------------------
n_before = len(df)
df = df.drop_duplicates()
df = df.replace([np.inf, -np.inf], np.nan)
df.loc[df["Packet_Length_Mean"] < 0, "Packet_Length_Mean"] = np.nan
df = df.dropna().reset_index(drop=True)
print(f"3. Cleaning: {n_before} -> {len(df)} rows ({n_before - len(df)} removed)")

# ------------------------------------------------------------------
# 4. ENCODING + FEATURE / LABEL SEPARATION
# ------------------------------------------------------------------
# Protocol is text (TCP/UDP/ICMP) -> one-hot encode into 0/1 columns
df_enc = pd.get_dummies(df, columns=["Protocol"], prefix="Proto", dtype=int)

# Labels and identifiers must never be inputs to the model
df_enc["Is_Attack"] = (df_enc["Label"] != "Normal").astype(int)
FEATURES = [c for c in df_enc.columns if c not in ("Flow_ID", "Label", "Is_Attack")]
assert "Label" not in FEATURES and "Is_Attack" not in FEATURES and "Flow_ID" not in FEATURES
X = df_enc[FEATURES]
y = df_enc["Label"]
print("4. Features used (%d): %s" % (len(FEATURES), FEATURES))
# Scaling: Random Forest and Isolation Forest split on thresholds, so they are not
# affected by feature scale. Scaling is therefore NOT required here.

# ------------------------------------------------------------------
# 5. TRAIN / TEST SPLIT
# ------------------------------------------------------------------
idx_train, idx_test = train_test_split(df_enc.index, test_size=0.25,
                                       stratify=y, random_state=SEED)
X_train, X_test = X.loc[idx_train], X.loc[idx_test]
y_train, y_test = y.loc[idx_train], y.loc[idx_test]
print(f"5. Train rows: {len(X_train)} | Test rows: {len(X_test)}")

# ------------------------------------------------------------------
# 6. RANDOM FOREST (supervised, multiclass)
# ------------------------------------------------------------------
rf = RandomForestClassifier(n_estimators=200, max_depth=12, min_samples_leaf=2,
                            class_weight="balanced", random_state=SEED, n_jobs=-1)
rf.fit(X_train, y_train)
pred_test = rf.predict(X_test)

acc = accuracy_score(y_test, pred_test)
labels = ["Normal", "DoS", "PortScan", "BruteForce"]
report_txt = classification_report(y_test, pred_test, labels=labels, digits=3)
report_dict = classification_report(y_test, pred_test, labels=labels, digits=4, output_dict=True)
cm = confusion_matrix(y_test, pred_test, labels=labels)
print("6. Random Forest test accuracy: %.4f" % acc)
print(report_txt)

# Binary view (Normal vs Attack) on the test set
yb_true = (y_test != "Normal").astype(int)
yb_pred = (pred_test != "Normal").astype(int)
bin_metrics = dict(precision=precision_score(yb_true, yb_pred),
                   recall=recall_score(yb_true, yb_pred),
                   f1=f1_score(yb_true, yb_pred),
                   accuracy=accuracy_score(yb_true, yb_pred))
print("   Binary (Normal vs Attack) test metrics:", {k: round(v, 4) for k, v in bin_metrics.items()})

# ------------------------------------------------------------------
# 7. ISOLATION FOREST (unsupervised - labels are NOT used)
# ------------------------------------------------------------------
CONTAMINATION = 0.10   # we expect roughly 10% of records to be unusual
iso = IsolationForest(n_estimators=200, contamination=CONTAMINATION, random_state=SEED, n_jobs=-1)
iso.fit(X)                                   # only features, no labels
iso_pred = iso.predict(X)                    # +1 = normal, -1 = anomaly
anomaly_score = -iso.score_samples(X)        # sklearn: higher score_samples = more normal, so we flip the sign
# after flipping: HIGHER anomaly_score = MORE anomalous
threshold = -iso.offset_                     # records with anomaly_score > threshold are flagged
print("7. Isolation Forest flagged %d of %d records (%.2f%%)" %
      ((iso_pred == -1).sum(), len(X), 100 * (iso_pred == -1).mean()))

# Optional demo: compare flags to the SIMULATED labels (limitation: simulated ground truth)
iso_flag = (iso_pred == -1).astype(int)
iso_vs_label = dict(precision=precision_score(df_enc["Is_Attack"], iso_flag),
                    recall=recall_score(df_enc["Is_Attack"], iso_flag),
                    f1=f1_score(df_enc["Is_Attack"], iso_flag))
print("   Isolation Forest vs simulated Attack label:", {k: round(v, 4) for k, v in iso_vs_label.items()})
print("   Flagged share per true class:")
print(pd.Series(iso_flag).groupby(df_enc["Label"]).mean().round(3).to_string())

# ------------------------------------------------------------------
# 8. FINAL RESULTS DATAFRAME
# ------------------------------------------------------------------
results = df.copy()                                    # original (readable) columns
results["Data_Split"] = np.where(results.index.isin(idx_train), "train", "test")
results["RF_Predicted_Label"] = rf.predict(X)
results["RF_Prediction"] = np.where(results["RF_Predicted_Label"] == "Normal", "Normal", "Attack")
results["IF_Prediction"] = np.where(iso_pred == -1, "Anomaly", "Normal")
results["Anomaly_Score"] = anomaly_score.round(5)
results["Suspicious"] = ((results["RF_Prediction"] == "Attack") | (results["IF_Prediction"] == "Anomaly"))
results.to_csv("network_intrusion_results.csv", index=False)

suspicious = results[results["Suspicious"]].sort_values("Anomaly_Score", ascending=False)
suspicious.to_csv("suspicious_traffic_report.csv", index=False)

joblib.dump(rf, "models/random_forest_model.joblib")
joblib.dump(iso, "models/isolation_forest_model.joblib")

# ------------------------------------------------------------------
# 9. VISUALISATIONS (saved as PNG)
# ------------------------------------------------------------------
# 9.1 class distribution
counts = df["Label"].value_counts().reindex(labels)
fig, ax = plt.subplots(1, 2, figsize=(10, 4))
colors = ["tab:green", "tab:red", "tab:orange", "tab:purple"]
bars = ax[0].bar(counts.index, counts.values, color=colors)
for b in bars:
    ax[0].text(b.get_x() + b.get_width() / 2, b.get_height() + 40, int(b.get_height()), ha="center")
ax[0].set_title("Traffic records per category (simulated)"); ax[0].set_xlabel("Category"); ax[0].set_ylabel("Number of records")
na = [counts["Normal"], counts.sum() - counts["Normal"]]
ax[1].pie(na, labels=["Normal", "Attack"], autopct="%1.1f%%", colors=["tab:green", "tab:red"], startangle=90)
ax[1].set_title("Normal vs Attack share")
plt.tight_layout(); plt.savefig("visualizations/01_class_distribution.png", dpi=150); plt.close()

# 9.2 confusion matrix
fig, ax = plt.subplots(figsize=(5.5, 4.6))
im = ax.imshow(cm, cmap="Blues")
ax.set_xticks(range(4)); ax.set_xticklabels(labels, rotation=30); ax.set_yticks(range(4)); ax.set_yticklabels(labels)
for i in range(4):
    for j in range(4):
        ax.text(j, i, cm[i, j], ha="center", va="center", color="white" if cm[i, j] > cm.max() / 2 else "black")
ax.set_xlabel("Predicted label"); ax.set_ylabel("True label"); ax.set_title("Random Forest confusion matrix (test set)")
plt.colorbar(im); plt.tight_layout(); plt.savefig("visualizations/02_confusion_matrix.png", dpi=150); plt.close()

# 9.3 anomaly score distribution
fig, ax = plt.subplots(figsize=(8, 4.2))
normal_scores = anomaly_score[iso_pred == 1]; flagged_scores = anomaly_score[iso_pred == -1]
bins = np.linspace(anomaly_score.min(), anomaly_score.max(), 60)
ax.hist(normal_scores, bins=bins, color="tab:blue", alpha=.8, label="Normal (not flagged)")
ax.hist(flagged_scores, bins=bins, color="tab:red", alpha=.8, label="Flagged as anomaly")
ax.axvline(threshold, color="black", ls="--", label=f"Threshold = {threshold:.3f}")
ax.set_xlabel("Anomaly score (higher = more unusual)"); ax.set_ylabel("Number of records")
ax.set_title("Isolation Forest anomaly score distribution"); ax.legend()
plt.tight_layout(); plt.savefig("visualizations/03_anomaly_score_distribution.png", dpi=150); plt.close()

# 9.4 feature importance
imp = pd.Series(rf.feature_importances_, index=FEATURES).sort_values()
fig, ax = plt.subplots(figsize=(7, 5))
ax.barh(imp.index, imp.values, color="teal")
ax.set_xlabel("Importance"); ax.set_title("Random Forest feature importance")
plt.tight_layout(); plt.savefig("visualizations/04_feature_importance.png", dpi=150); plt.close()

# ------------------------------------------------------------------
# 10. SUMMARY + metrics file (used later in the report)
# ------------------------------------------------------------------
n = len(results)
n_attack_pred = int((results["RF_Prediction"] == "Attack").sum())
n_anom = int((results["IF_Prediction"] == "Anomaly").sum())
summary = {
    "rows_loaded": int(n_before), "rows_after_cleaning": int(n),
    "train_rows": int(len(X_train)), "test_rows": int(len(X_test)),
    "rf_test_accuracy": acc, "rf_report": report_dict, "confusion_matrix": cm.tolist(),
    "binary_metrics": bin_metrics, "iso_vs_simulated_labels": iso_vs_label,
    "iso_flagged": n_anom, "iso_flagged_pct": 100 * n_anom / n,
    "rf_attack_predicted": n_attack_pred, "rf_normal_predicted": int(n - n_attack_pred),
    "suspicious_total": int(len(suspicious)),
    "feature_importance": imp.sort_values(ascending=False).round(4).to_dict(),
    "iso_flag_rate_by_class": pd.Series(iso_flag).groupby(df_enc["Label"]).mean().round(4).to_dict(),
    "true_class_counts": counts.to_dict(), "threshold": float(threshold),
}
with open("models/metrics_summary.json", "w") as f:
    json.dump(summary, f, indent=2)

print("\n================ SUMMARY ================")
print("Total records analysed        :", n)
print("RF predicted Normal / Attack  :", n - n_attack_pred, "/", n_attack_pred)
print("Isolation Forest anomalies    : %d (%.2f%%)" % (n_anom, 100 * n_anom / n))
print("Suspicious (RF attack OR IF anomaly):", len(suspicious))
print("\nSample suspicious records (highest anomaly scores):")
print(suspicious[["Flow_ID", "Destination_Port", "Protocol", "Flow_Duration", "Total_Fwd_Packets",
                  "RF_Predicted_Label", "IF_Prediction", "Anomaly_Score"]].head(5).to_string(index=False))
print("\nFiles: network_intrusion_results.csv, suspicious_traffic_report.csv,")
print("       visualizations/*.png (4), models/*.joblib (2), models/metrics_summary.json")
