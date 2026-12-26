# IoTSentinel
A Streamlit dashboard for an IoT intrusion detection system. It classifies network flows as normal or malicious. It detects only and does not block traffic

# IoT Sentinel

A Streamlit dashboard for an IoT intrusion detection system. It classifies network flows as **normal** or **malicious**. It detects only and does not block traffic.

## Features

- Overview of packets, flows and classifications
- Live monitoring with CSV export
- Traffic statistics for each device
- Alerts for flows flagged as malicious
- Model comparison and confusion matrix
- Demo mode with simulated traffic (no ESP32 or model needed)

## Project files

```
PROJECT/
├── app.py          # dashboard
├── features.py     # features shared by training and live detection
└── README.md
```

## Quick start (demo mode)

First install [Python](https://www.python.org/downloads/). If the installer shows **Add python.exe to PATH**, tick it.

Download this project, open the folder in VS Code, then click **Terminal > New Terminal**.

### Windows

```powershell
py -m pip install streamlit plotly pandas joblib
py -m streamlit run app.py
```

If `py` is not recognised, use `python` instead.

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install streamlit plotly pandas joblib
python -m streamlit run app.py
```

The dashboard opens at <http://localhost:8501>. Keep **Demo (simulated)** selected and press **Start**.

Press `Ctrl+C` in the terminal to stop the dashboard.

## Live detection

Run Zeek and the dashboard on the same Linux gateway, with your IoT devices connected through it. Use only an isolated lab network that you are allowed to monitor.

### 1. Install the packages

Follow the macOS / Linux steps above, then run:

```bash
python -m pip install scikit-learn lightgbm
```

Install [Zeek](https://docs.zeek.org) as well.

### 2. Add your trained models

This project does not include trained models. Create a `models` folder:

```
models/
├── random_forest.joblib
├── svm.joblib
├── lightgbm.joblib
└── metrics.json
```

Each `.joblib` file must be a full scikit-learn `Pipeline` (preprocessing and model) trained on the columns from `features.py`, with `0` = normal and `1` = malicious. Only load model files from people you trust.

`metrics.json` uses this format. Replace the zeros with your own test results and add one entry per model:

```json
{
  "random_forest": {
    "accuracy": 0.0,
    "precision": 0.0,
    "recall": 0.0,
    "f1": 0.0,
    "confusion_matrix": [[0, 0], [0, 0]]
  }
}
```

The confusion matrix order is `[[TN, FP], [FN, TP]]`.

### 3. Capture traffic

In a second terminal, from the project folder, run this command. Replace `wlan0` with your hotspot interface.

```bash
sudo zeek -C -i wlan0 LogAscii::use_json=T
```

### 4. Start monitoring

In the dashboard sidebar, choose **Zeek log**, select a model and press **Start**. Flows appear after Zeek finishes logging each connection.

## Settings

- To name your devices, edit `DEVICE_NAMES` in `app.py` with their IP addresses.
- The dashboard keeps the latest 5,000 flows. Refreshing the browser clears them, so export the CSV first.

## Troubleshooting

| Problem | Fix |
|---|---|
| `Python was not found` (Windows) | Try `py`. If that fails, install Python and restart VS Code. |
| Microsoft Store message still appears | In **Settings > Apps > Advanced app settings > App execution aliases**, turn off the Python entries labelled **App Installer**. |
| `No module named streamlit` | Run the install command again with the same `py` or `python` you use to start the app. |
| `venv` fails on Ubuntu | Run `sudo apt install python3-venv`. |
| `sudo: zeek: command not found` | Use the full path, often `/opt/zeek/bin/zeek`. |
| Model does not load | Install the same `scikit-learn` and `lightgbm` versions used for training. |
