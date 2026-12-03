"""Reusable inference functions for the SENTINEL-X AI web dashboard."""
from __future__ import annotations

from pathlib import Path
import joblib
import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"
RF_PATH = MODEL_DIR / "random_forest_model.joblib"
IF_PATH = MODEL_DIR / "isolation_forest_model.joblib"

NUMERIC_FEATURES = [
    "Destination_Port", "Flow_Duration", "Total_Fwd_Packets",
    "Total_Bwd_Packets", "Total_Fwd_Bytes", "Total_Bwd_Bytes",
    "Flow_Bytes_per_s", "Flow_Packets_per_s", "Packet_Length_Mean",
    "Packet_Length_Std", "Flow_IAT_Mean",
]


def load_models():
    """Load the two trained models stored in the project/models folder."""
    if not RF_PATH.exists() or not IF_PATH.exists():
        raise FileNotFoundError(
            "Trained model files were not found. Keep the models/ folder beside app.py."
        )
    return joblib.load(RF_PATH), joblib.load(IF_PATH)


def prepare_features(raw_df: pd.DataFrame, expected_features) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    """Clean supported flow CSV data and align it to the model's training columns.

    Supported input: the project's flow schema with the 11 numeric columns and
    either a Protocol column (TCP/UDP/ICMP) or Proto_TCP/Proto_UDP/Proto_ICMP.
    Label and Flow_ID are retained for display but never passed to the models.
    """
    if not isinstance(raw_df, pd.DataFrame) or raw_df.empty:
        raise ValueError("The uploaded CSV has no data rows.")

    missing_numeric = [c for c in NUMERIC_FEATURES if c not in raw_df.columns]
    has_protocol = "Protocol" in raw_df.columns
    has_encoded_protocol = any(c in raw_df.columns for c in ("Proto_ICMP", "Proto_TCP", "Proto_UDP"))
    if missing_numeric or not (has_protocol or has_encoded_protocol):
        missing = missing_numeric + ([] if (has_protocol or has_encoded_protocol) else ["Protocol or Proto_ICMP/Proto_TCP/Proto_UDP"])
        raise ValueError("CSV schema is not compatible with this model. Missing: " + ", ".join(missing))

    original = raw_df.copy()
    work = raw_df.copy()
    initial_rows = len(work)
    duplicate_count = int(work.duplicated().sum())
    work = work.drop_duplicates().copy()

    for col in NUMERIC_FEATURES:
        work[col] = pd.to_numeric(work[col], errors="coerce")
    work[NUMERIC_FEATURES] = work[NUMERIC_FEATURES].replace([np.inf, -np.inf], np.nan)
    invalid_packet_lengths = int((work["Packet_Length_Mean"] < 0).sum())
    work.loc[work["Packet_Length_Mean"] < 0, "Packet_Length_Mean"] = np.nan
    before_dropna = len(work)
    work = work.dropna(subset=NUMERIC_FEATURES).copy()
    removed_missing_or_invalid = before_dropna - len(work)

    # Preserve any available identifier and label for display only.
    display_cols = [c for c in ("Flow_ID", "Protocol", "Label") if c in work.columns]
    display = work[display_cols].copy() if display_cols else pd.DataFrame(index=work.index)

    if "Protocol" in work.columns:
        protocol = work["Protocol"].astype(str).str.upper()
        for proto in ("ICMP", "TCP", "UDP"):
            work[f"Proto_{proto}"] = (protocol == proto).astype(int)
    for proto in ("ICMP", "TCP", "UDP"):
        col = f"Proto_{proto}"
        if col not in work.columns:
            work[col] = 0
        else:
            work[col] = pd.to_numeric(work[col], errors="coerce").fillna(0).astype(int)

    expected_features = list(expected_features)
    absent = [c for c in expected_features if c not in work.columns]
    if absent:
        raise ValueError("Could not construct model features: " + ", ".join(absent))

    X = work[expected_features].apply(pd.to_numeric, errors="coerce")
    valid_mask = X.notna().all(axis=1) & np.isfinite(X).all(axis=1)
    X = X.loc[valid_mask].copy()
    display = display.loc[X.index].copy()
    # Keep original traffic columns for the results table, excluding rows removed above.
    cleaned_original = work.loc[X.index].copy()
    if "Flow_ID" not in cleaned_original.columns:
        cleaned_original.insert(0, "Record_ID", [f"ROW-{i+1:05d}" for i in range(len(cleaned_original))])
    if "Protocol" not in cleaned_original.columns:
        proto_cols = [c for c in ("Proto_ICMP", "Proto_TCP", "Proto_UDP") if c in cleaned_original.columns]
        cleaned_original["Protocol"] = cleaned_original[proto_cols].idxmax(axis=1).str.replace("Proto_", "", regex=False) if proto_cols else "Unknown"

    info = {
        "input_rows": int(initial_rows),
        "duplicate_rows_removed": duplicate_count,
        "invalid_packet_length_values": invalid_packet_lengths,
        "missing_or_invalid_rows_removed": int(removed_missing_or_invalid),
        "rows_analyzed": int(len(X)),
    }
    return X, cleaned_original.reset_index(drop=True), info


def predict_traffic(raw_df: pd.DataFrame, rf_model, isolation_model):
    """Run both saved models and return a result table plus cleaning summary."""
    expected = getattr(rf_model, "feature_names_in_", None)
    if expected is None:
        raise ValueError("Random Forest model does not contain its expected feature names.")
    X, cleaned, info = prepare_features(raw_df, expected)
    rf_predictions = rf_model.predict(X)
    if_predictions = isolation_model.predict(X)  # +1 normal, -1 anomaly
    anomaly_scores = -isolation_model.score_samples(X)  # higher = more unusual

    results = cleaned.copy()
    results["RF_Predicted_Label"] = rf_predictions
    results["RF_Prediction"] = np.where(results["RF_Predicted_Label"] == "Normal", "Normal", "Attack")
    results["IF_Prediction"] = np.where(if_predictions == -1, "Anomaly", "Normal")
    results["Anomaly_Score"] = np.round(anomaly_scores, 5)
    results["Suspicious"] = (results["RF_Prediction"] == "Attack") | (results["IF_Prediction"] == "Anomaly")
    suspicious = results[results["Suspicious"]].sort_values("Anomaly_Score", ascending=False).copy()
    return results, suspicious, info
