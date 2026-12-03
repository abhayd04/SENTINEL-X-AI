# SENTINEL-X AI — Web Dashboard

This adds a local browser-based website to the existing SENTINEL-X AI machine-learning project. The dashboard loads the trained Random Forest and Isolation Forest models from `models/`.

## Run on macOS

1. Extract the ZIP file.
2. Open Terminal and move into the `SENTINEL_X_AI` folder.
3. Create and activate a virtual environment:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

4. Install dependencies:

   ```bash
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   ```

5. Start the website:

   ```bash
   streamlit run app.py
   ```

6. Streamlit will show a local URL, usually `http://localhost:8501`. Open it in your browser. Keep the Terminal window running while using the site.

## Website features

- Overview dashboard using the included sample data.
- Upload a compatible network-flow CSV.
- Run both saved ML models on the uploaded records.
- View all predictions and suspicious records.
- Download prediction and suspicious-record CSV reports.
- View model explanations, stored training metrics and feature importance.

## Supported CSV format

The uploaded CSV must contain these numeric features:

`Destination_Port`, `Flow_Duration`, `Total_Fwd_Packets`, `Total_Bwd_Packets`, `Total_Fwd_Bytes`, `Total_Bwd_Bytes`, `Flow_Bytes_per_s`, `Flow_Packets_per_s`, `Packet_Length_Mean`, `Packet_Length_Std`, `Flow_IAT_Mean`

It must also contain `Protocol` with TCP/UDP/ICMP values, or the one-hot columns `Proto_ICMP`, `Proto_TCP`, and `Proto_UDP`. `Flow_ID` and `Label` are optional and are not passed into the models.

## Important notes

- This is a **local website**, not a public internet-hosted service. To demonstrate it, run it on the laptop and open the local URL in a browser.
- The bundled dataset is simulated academic demonstration data, not genuine defence traffic and not CICIDS2017/UNSW-NB15.
- The bundled model files were serialized with scikit-learn 1.9.1. Use the pinned version in `requirements.txt` to reduce model compatibility warnings.
- A suspicious flag is a model output for human review, not proof of a cyberattack.
