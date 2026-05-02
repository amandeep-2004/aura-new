#!/usr/bin/env python3
"""
Real-time Network Intrusion Detection - Packet Capture & Feature Conversion
============================================================================
Usage:
    sudo /path/to/venv/bin/python3 realtime_capture.py -i wlp0s20f3 -d 30 -o predict_input.csv

    # Convert an already-captured CSV without re-capturing:
    python3 realtime_capture.py --raw sample.csv -o predict_input.csv
"""

import subprocess
import argparse
import os
import sys
import time
import signal
import shutil
import pandas as pd
import numpy as np

# -- Binary path (handles sudo's restricted PATH) ------------------------------
CICFLOWMETER_BIN = (
    "/home/abin/Desktop/aura/venv/bin/cicflowmeter"
    if os.path.exists("/home/abin/Desktop/aura/venv/bin/cicflowmeter")
    else (shutil.which("cicflowmeter") or "cicflowmeter")
)

# -- Column mapping: CICFlowMeter -> CICIDS2017 ---------------------------------
COLUMN_MAP = {
    "dst_port":           "Destination Port",
    "flow_duration":      "Flow Duration",
    "tot_fwd_pkts":       "Total Fwd Packets",
    "tot_bwd_pkts":       "Total Backward Packets",
    "totlen_fwd_pkts":    "Total Length of Fwd Packets",
    "totlen_bwd_pkts":    "Total Length of Bwd Packets",
    "fwd_pkt_len_max":    "Fwd Packet Length Max",
    "fwd_pkt_len_min":    "Fwd Packet Length Min",
    "fwd_pkt_len_mean":   "Fwd Packet Length Mean",
    "fwd_pkt_len_std":    "Fwd Packet Length Std",
    "bwd_pkt_len_max":    "Bwd Packet Length Max",
    "bwd_pkt_len_min":    "Bwd Packet Length Min",
    "bwd_pkt_len_mean":   "Bwd Packet Length Mean",
    "bwd_pkt_len_std":    "Bwd Packet Length Std",
    "flow_byts_s":        "Flow Bytes/s",
    "flow_pkts_s":        "Flow Packets/s",
    "flow_iat_mean":      "Flow IAT Mean",
    "flow_iat_std":       "Flow IAT Std",
    "flow_iat_max":       "Flow IAT Max",
    "flow_iat_min":       "Flow IAT Min",
    "fwd_iat_tot":        "Fwd IAT Total",
    "fwd_iat_mean":       "Fwd IAT Mean",
    "fwd_iat_std":        "Fwd IAT Std",
    "fwd_iat_max":        "Fwd IAT Max",
    "fwd_iat_min":        "Fwd IAT Min",
    "bwd_iat_tot":        "Bwd IAT Total",
    "bwd_iat_mean":       "Bwd IAT Mean",
    "bwd_iat_std":        "Bwd IAT Std",
    "bwd_iat_max":        "Bwd IAT Max",
    "bwd_iat_min":        "Bwd IAT Min",
    "fwd_psh_flags":      "Fwd PSH Flags",
    "bwd_psh_flags":      "Bwd PSH Flags",
    "fwd_urg_flags":      "Fwd URG Flags",
    "bwd_urg_flags":      "Bwd URG Flags",
    "fwd_header_len":     "Fwd Header Length",
    "bwd_header_len":     "Bwd Header Length",
    "fwd_pkts_s":         "Fwd Packets/s",
    "bwd_pkts_s":         "Bwd Packets/s",
    "pkt_len_min":        "Min Packet Length",
    "pkt_len_max":        "Max Packet Length",
    "pkt_len_mean":       "Packet Length Mean",
    "pkt_len_std":        "Packet Length Std",
    "pkt_len_var":        "Packet Length Variance",
    "fin_flag_cnt":       "FIN Flag Count",
    "syn_flag_cnt":       "SYN Flag Count",
    "rst_flag_cnt":       "RST Flag Count",
    "psh_flag_cnt":       "PSH Flag Count",
    "ack_flag_cnt":       "ACK Flag Count",
    "urg_flag_cnt":       "URG Flag Count",
    "cwr_flag_count":     "CWE Flag Count",
    "ece_flag_cnt":       "ECE Flag Count",
    "down_up_ratio":      "Down/Up Ratio",
    "pkt_size_avg":       "Average Packet Size",
    "fwd_seg_size_avg":   "Avg Fwd Segment Size",
    "bwd_seg_size_avg":   "Avg Bwd Segment Size",
    "init_fwd_win_byts":  "Init_Win_bytes_forward",
    "init_bwd_win_byts":  "Init_Win_bytes_backward",
    "fwd_act_data_pkts":  "act_data_pkt_fwd",
    "fwd_seg_size_min":   "min_seg_size_forward",
    "active_mean":        "Active Mean",
    "active_std":         "Active Std",
    "active_max":         "Active Max",
    "active_min":         "Active Min",
    "idle_mean":          "Idle Mean",
    "idle_std":           "Idle Std",
    "idle_max":           "Idle Max",
    "idle_min":           "Idle Min",
    "fwd_byts_b_avg":     "Fwd Avg Bytes/Bulk",
    "fwd_pkts_b_avg":     "Fwd Avg Packets/Bulk",
    "fwd_blk_rate_avg":   "Fwd Avg Bulk Rate",
    "bwd_byts_b_avg":     "Bwd Avg Bytes/Bulk",
    "bwd_pkts_b_avg":     "Bwd Avg Packets/Bulk",
    "bwd_blk_rate_avg":   "Bwd Avg Bulk Rate",
    "subflow_fwd_pkts":   "Subflow Fwd Packets",
    "subflow_fwd_byts":   "Subflow Fwd Bytes",
    "subflow_bwd_pkts":   "Subflow Bwd Packets",
    "subflow_bwd_byts":   "Subflow Bwd Bytes",
}

# -- 78 features in model order ------------------------------------------------
MODEL_FEATURES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Header Length", "Bwd Header Length",
    "Fwd Packets/s", "Bwd Packets/s",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count",
    "ACK Flag Count", "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size",
    "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets", "Subflow Fwd Bytes",
    "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward",
    "act_data_pkt_fwd", "min_seg_size_forward",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]


# -- Helpers: detect output file written by cicflowmeter ----------------------

def snapshot_csvs(dirs):
    """Record {filepath: mtime} for every CSV currently in dirs."""
    snap = {}
    for d in dirs:
        if os.path.isdir(d):
            for f in os.listdir(d):
                if f.endswith(".csv"):
                    fp = os.path.join(d, f)
                    try:
                        snap[fp] = os.path.getmtime(fp)
                    except OSError:
                        pass
    return snap


def find_new_csv(before_snap, dirs):
    """Return the first CSV that is new or modified since before_snap."""
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for f in os.listdir(d):
            if not f.endswith(".csv"):
                continue
            fp = os.path.join(d, f)
            try:
                mtime = os.path.getmtime(fp)
                size  = os.path.getsize(fp)
            except OSError:
                continue
            if (fp not in before_snap or before_snap[fp] != mtime) and size > 0:
                return fp
    return ""


# -- Capture -------------------------------------------------------------------

def capture_flows(interface: str, duration: int) -> str:
    """
    Runs CICFlowMeter for `duration` seconds.
    Detects wherever it writes its output CSV and returns that path.
    Returns "" on failure.
    """
    search_dirs = [
        "/tmp",
        os.getcwd(),
        os.path.expanduser("~"),
        os.path.expanduser("~/flows"),
    ]

    before = snapshot_csvs(search_dirs)

    # We pass /tmp/cicflow_out.csv; if cicflowmeter ignores it we'll detect the real one
    explicit_out = "/tmp/cicflow_out.csv"
    if os.path.exists(explicit_out):
        os.remove(explicit_out)

    cmd = [CICFLOWMETER_BIN, "-i", interface, "--csv", explicit_out]

    print(f"\n{'='*55}")
    print(f"  Binary   : {CICFLOWMETER_BIN}")
    print(f"  Interface: {interface}")
    print(f"  Duration : {duration}s")
    print(f"  Command  : {' '.join(cmd)}")
    print(f"{'='*55}\n")

    import platform
    is_windows = platform.system().lower() == "windows"
    
    env = os.environ.copy()
    env["AURA_TIMEOUT"] = str(duration)
    
    try:
        kwargs = {}
        if not is_windows:
            kwargs['preexec_fn'] = os.setsid
            
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            **kwargs
        )
    except FileNotFoundError:
        print(f"[ERROR] cicflowmeter not found: {CICFLOWMETER_BIN}")
        return ""

    print(f"[*] Capturing for {duration} seconds... (will automatically finish)\n")
    try:
        for remaining in range(duration, 0, -1):
            print(f"    {remaining:3d}s remaining ...", end="\r", flush=True)
            time.sleep(1)
        print()
    except KeyboardInterrupt:
        print("\n[*] Stopped early by user.")
        proc.terminate()

    print("[*] Waiting for CICFlowMeter to flush flows ...")
    try:
        # Give it up to 15 extra seconds beyond duration to parse and save the CSV
        stdout, stderr = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        print("[!] Timeout expired. Force killing.")
        proc.terminate()
        stdout, stderr = proc.communicate()

    # Print any output from cicflowmeter — helpful for debugging
    out_text = stdout.decode(errors="replace").strip()
    err_text = stderr.decode(errors="replace").strip()
    if out_text:
        print(f"\n[cicflowmeter stdout]\n{out_text}")
    if err_text:
        print(f"\n[cicflowmeter stderr]\n{err_text}")

    # Poll for output file (up to 10s)
    print("\n[*] Searching for output CSV ...")
    found = ""
    for attempt in range(10):
        time.sleep(1)
        if os.path.exists(explicit_out) and os.path.getsize(explicit_out) > 0:
            found = explicit_out
            break
        found = find_new_csv(before, search_dirs)
        if found:
            break
        print(f"    Waiting ... ({attempt+1}/10)", end="\r", flush=True)

    if not found:
        print("\n[ERROR] No output CSV found after capture.")
        print("\n[DEBUG] All CSVs currently in search dirs:")
        for d in search_dirs:
            if os.path.isdir(d):
                csvs = [f for f in os.listdir(d) if f.endswith(".csv")]
                print(f"  {d}: {csvs if csvs else '(none)'}")
        return ""

    print(f"\n[+] Found: {found}  ({os.path.getsize(found):,} bytes)")
    return found


# -- Conversion ----------------------------------------------------------------

def convert(raw_csv: str) -> pd.DataFrame:
    print(f"\n[*] Reading: {raw_csv}")
    raw = pd.read_csv(raw_csv)
    raw.columns = raw.columns.str.strip().str.lower()

    print(f"[*] Total flows captured: {len(raw)}")

    # Show first 5 rows of raw output
    print(f"\n{'-'*60}")
    print("  First 5 rows — RAW CICFlowMeter output")
    print(f"{'-'*60}")
    pd.set_option("display.max_columns", 8)
    pd.set_option("display.width", 120)
    pd.set_option("display.max_colwidth", 15)
    print(raw.head())
    print(f"{'-'*60}\n")

    if raw.empty:
        print("[!] No data to convert.")
        return pd.DataFrame(columns=MODEL_FEATURES)

    # Ensure source IP is preserved before dropping other metadata
    source_ips = raw['src_ip'] if 'src_ip' in raw.columns else pd.Series(["Unknown"] * len(raw))

    # Drop non-feature metadata columns
    raw.drop(columns=[c for c in ["src_ip", "dst_ip", "src_port", "timestamp", "protocol"]
                      if c in raw.columns], inplace=True)

    # Rename to CICIDS2017 names
    raw.rename(columns=COLUMN_MAP, inplace=True)

    # Fwd Header Length.1 is a duplicate of Fwd Header Length in the original dataset
    if "Fwd Header Length" in raw.columns:
        raw["Fwd Header Length.1"] = raw["Fwd Header Length"]

    # Fill any missing features with 0
    missing = [f for f in MODEL_FEATURES if f not in raw.columns]
    if missing:
        print(f"[!] Missing features (filled with 0): {missing}")
        for col in missing:
            raw[col] = 0

    result = raw[MODEL_FEATURES].copy()
    result["Source IP"] = source_ips.values
    result.replace([np.inf, -np.inf], np.nan, inplace=True)
    result.fillna(0, inplace=True)

    # Show first 5 rows of converted output
    print(f"{'-'*60}")
    print("  First 5 rows — CONVERTED model input (78 features)")
    print(f"{'-'*60}")
    print(result.head())
    print(f"{'-'*60}\n")

    return result


# -- Main ----------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Capture live traffic with CICFlowMeter and convert to CICIDS2017 model format."
    )
    parser.add_argument("-i", "--interface", default="wlp0s20f3",
                        help="Network interface (default: wlp0s20f3)")
    parser.add_argument("-d", "--duration", type=int, default=30,
                        help="Capture duration in seconds (default: 30)")
    parser.add_argument("-o", "--output", default="predict_input.csv",
                        help="Output CSV for model prediction (default: predict_input.csv)")
    parser.add_argument("--raw", default="",
                        help="Skip capture; convert an existing CICFlowMeter CSV directly")
    args = parser.parse_args()

    if args.raw:
        if not os.path.exists(args.raw):
            print(f"[ERROR] File not found: {args.raw}")
            sys.exit(1)
        raw_csv = args.raw
        print(f"[*] Using existing file: {raw_csv}")
    else:
        raw_csv = capture_flows(args.interface, args.duration)
        if not raw_csv:
            sys.exit(1)

    model_df = convert(raw_csv)

    if model_df.empty:
        print("[!] 0 rows after conversion — nothing saved.")
        sys.exit(1)

    model_df.to_csv(args.output, index=False)
    print(f"[+] Saved {len(model_df)} flows -> '{args.output}'  shape: {model_df.shape}")
    print(f"[*] Feed to model:  python predict.py --input {args.output}\n")


if __name__ == "__main__":
    main()