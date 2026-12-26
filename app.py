"""IoT Sentinel dashboard. Run with: streamlit run app.py

Expects (for live mode):
  models/*.joblib      full sklearn Pipelines (preprocessing + model), 0=normal, 1=malicious
  models/metrics.json  {"random_forest": {"accuracy": .., "precision": .., "recall": ..,
                        "f1": .., "confusion_matrix": [[tn, fp], [fn, tp]]}, ...}
"""
import json
import random
import time
from datetime import datetime
from pathlib import Path

import joblib
import pandas as pd
import plotly.express as px
import streamlit as st

from features import FEATURES, prepare

MODEL_DIR = Path("models")
DEVICE_NAMES = {"10.42.0.11": "ESP32-01", "10.42.0.12": "ESP32-02"}  # edit for your lab
MAX_ROWS = 5000
DEMO, LIVE = "Demo (simulated)", "Zeek log"
COLORS = {"Normal": "#1b7f79", "Malicious": "#c1292e"}
COLUMNS = ["time", "device", "dst_ip", "proto", "resp_port", "duration",
           "orig_bytes", "resp_bytes", "prediction", "model"]

st.set_page_config(page_title="IoT Sentinel", page_icon="🛡️", layout="wide")
ss = st.session_state
ss.setdefault("history", pd.DataFrame())
ss.setdefault("offset", 0)
ss.setdefault("running", False)


def reset():
    """Clear history so simulated and real flows never mix."""
    ss.history, ss.offset, ss.running = pd.DataFrame(), 0, False


@st.cache_resource
def load_model(path: str):
    return joblib.load(path)


def read_new_flows(path: Path) -> pd.DataFrame:
    """Read only the lines added to a JSON conn.log since the last check."""
    if not path.exists():
        return pd.DataFrame()
    if path.stat().st_size < ss.offset:  # log was restarted
        ss.offset = 0
    with path.open("rb") as f:
        f.seek(ss.offset)
        chunk = f.read()
    end = chunk.rfind(b"\n") + 1  # leave a half-written line for next time
    ss.offset += end
    return pd.DataFrame([json.loads(line) for line in chunk[:end].splitlines()
                         if line.startswith(b"{")])


def demo_flows() -> pd.DataFrame:
    rows = []
    for _ in range(random.randint(1, 5)):
        proto, port = random.choice([("udp", 53), ("tcp", 80), ("tcp", 1883)])
        rows.append({
            "ts": time.time(), "id.orig_h": f"10.42.0.{random.randint(11, 13)}",
            "id.resp_h": "10.42.0.1", "id.resp_p": port, "proto": proto,
            "conn_state": "SF", "duration": random.uniform(0.01, 3),
            "orig_pkts": random.randint(1, 40), "resp_pkts": random.randint(0, 30),
            "orig_bytes": random.randint(40, 4000), "resp_bytes": random.randint(0, 3000)})
    return pd.DataFrame(rows)


def ingest(source, log_path, model_path):
    raw = demo_flows() if source == DEMO else read_new_flows(Path(log_path))
    if raw.empty:
        return
    df = prepare(raw)
    if source == DEMO:
        labels = [int(random.random() < 0.05) for _ in range(len(df))]
        df["model"] = "simulated"
    else:
        labels = load_model(str(model_path)).predict(df[FEATURES])
        df["model"] = model_path.stem
    df["prediction"] = ["Malicious" if int(p) == 1 else "Normal" for p in labels]
    df["time"] = [datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S") for t in df["ts"]]
    df["device"] = df["src_ip"].map(DEVICE_NAMES).fillna(df["src_ip"])
    ss.history = pd.concat([ss.history, df], ignore_index=True).tail(MAX_ROWS)


def evaluation():
    path = MODEL_DIR / "metrics.json"
    if not path.exists():
        st.info("No results yet. Have your training script save models/metrics.json.")
        return
    metrics = json.loads(path.read_text())
    table = pd.DataFrame(metrics).T[["accuracy", "precision", "recall", "f1"]].astype(float)
    st.dataframe(table)
    long = table.reset_index().melt(id_vars="index", var_name="metric", value_name="score")
    st.plotly_chart(px.bar(long, x="metric", y="score", color="index",
                           barmode="group", range_y=[0, 1]))
    name = st.selectbox("Confusion matrix for", list(metrics))
    classes = ["Normal", "Malicious"]
    st.plotly_chart(px.imshow(metrics[name]["confusion_matrix"], text_auto=True,
                              x=classes, y=classes, labels={"x": "Predicted", "y": "Actual"}))


with st.sidebar:
    st.title("🛡️ IoT Sentinel")
    page = st.radio("Page", ["Overview", "Live monitoring", "Devices",
                             "Alerts", "Model evaluation"])
    source = st.radio("Data source", [DEMO, LIVE], on_change=reset)
    log_path = st.text_input("Zeek conn.log path", "conn.log", on_change=reset)
    models = {p.stem: p for p in sorted(MODEL_DIR.glob("*.joblib"))}
    choice = st.selectbox("Model", list(models), disabled=source == DEMO)
    ready = source == DEMO or bool(models)
    if not ready:
        st.warning("Add a trained .joblib model to the models folder.")
    elif source == LIVE and not Path(log_path).exists():
        st.info("conn.log not found yet. Start Zeek or check the path.")
    left, right = st.columns(2)
    left.button("Start", on_click=lambda: ss.update(running=True),
                disabled=ss.running or not ready)
    right.button("Stop", on_click=lambda: ss.update(running=False), disabled=not ss.running)


@st.fragment(run_every="2s" if ss.running else None)
def dashboard():
    if ss.running and ready:
        ingest(source, log_path, models.get(choice))
    st.header(page)
    if page == "Model evaluation":
        evaluation()
        return
    if source == DEMO:
        st.warning("Demo mode: traffic and predictions are simulated, not model output.")
    h = ss.history
    if h.empty:
        st.info("No flows yet. Press Start in the sidebar.")
        return
    bad = h[h["prediction"] == "Malicious"]

    if page == "Overview":
        a, b, c, d = st.columns(4)
        a.metric("Packets", f"{int(h['orig_pkts'].sum() + h['resp_pkts'].sum()):,}")
        b.metric("Flows analysed", f"{len(h):,}")
        c.metric("Normal flows", f"{len(h) - len(bad):,}")
        d.metric("Malicious flows", f"{len(bad):,}")
        st.plotly_chart(px.pie(h, names="prediction", color="prediction",
                               color_discrete_map=COLORS, hole=0.55))
        st.caption(f"Totals cover the latest {MAX_ROWS:,} flows at most.")
    elif page == "Live monitoring":
        st.dataframe(h[COLUMNS].iloc[::-1], hide_index=True)
        st.download_button("Export history as CSV", h[COLUMNS].to_csv(index=False),
                           "detections.csv", "text/csv")
    elif page == "Devices":
        stats = h.assign(packets=h["orig_pkts"] + h["resp_pkts"],
                         bytes=h["orig_bytes"] + h["resp_bytes"],
                         malicious=h["prediction"] == "Malicious")
        st.dataframe(stats.groupby(["device", "src_ip", "proto"], as_index=False).agg(
            flows=("ts", "size"), packets=("packets", "sum"),
            bytes=("bytes", "sum"), malicious=("malicious", "sum")), hide_index=True)
    elif bad.empty:
        st.success("No flows flagged as malicious so far.")
    else:
        st.error(f"{len(bad)} flows flagged as malicious. Detection only: nothing is blocked.")
        st.dataframe(bad[COLUMNS].iloc[::-1], hide_index=True)


dashboard()
