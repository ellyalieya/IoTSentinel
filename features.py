"""Shared feature schema. Import this in BOTH training and the dashboard."""
import pandas as pd

NUMERIC = ["resp_port", "duration", "orig_pkts", "resp_pkts",
           "orig_bytes", "resp_bytes", "pkt_rate", "byte_rate"]
CATEGORICAL = ["proto", "conn_state"]  # conn_state reflects TCP flag behaviour
FEATURES = NUMERIC + CATEGORICAL

ZEEK_COLUMNS = ["ts", "id.orig_h", "id.resp_h", "id.resp_p", "proto", "conn_state",
                "duration", "orig_pkts", "resp_pkts", "orig_bytes", "resp_bytes"]


def prepare(raw: pd.DataFrame) -> pd.DataFrame:
    """Turn Zeek conn.log records into model-ready columns."""
    df = raw.reindex(columns=ZEEK_COLUMNS).rename(columns={
        "id.orig_h": "src_ip", "id.resp_h": "dst_ip", "id.resp_p": "resp_port"})
    for col in ["ts", "resp_port", "duration", "orig_pkts", "resp_pkts",
                "orig_bytes", "resp_bytes"]:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)
    for col in CATEGORICAL:
        df[col] = df[col].fillna("unknown").astype(str)
    seconds = df["duration"].clip(lower=0.001)
    df["pkt_rate"] = (df["orig_pkts"] + df["resp_pkts"]) / seconds
    df["byte_rate"] = (df["orig_bytes"] + df["resp_bytes"]) / seconds
    return df
