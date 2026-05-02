import subprocess
import os
import sys
import json
import pandas as pd
import streamlit as st

OSINT_DIR = os.path.join(os.path.dirname(__file__), "osint-harvester")

def run_osint_harvester(keyword, severity, live=True, poc=True, correlate=True):
    cmd = [sys.executable, "main.py"]
    if keyword:
        cmd.extend(["--keyword", keyword])
    if severity and severity != "ANY":
        cmd.extend(["--severity", severity])
    if live:
        cmd.append("--live")
    if poc:
        cmd.append("--poc")
    if correlate:
        cmd.append("--correlate")
        
    try:
        # Run process inside the osint directory to respect its relative data paths
        result = subprocess.run(
            cmd,
            cwd=OSINT_DIR,
            capture_output=True,
            text=True,
            check=True
        )
        return True, result.stdout
    except subprocess.CalledProcessError as e:
        return False, e.stderr

def load_osint_results():
    results = {}
    
    # Load CVEs
    cve_path = os.path.join(OSINT_DIR, "data", "latest_cves.csv")
    if os.path.exists(cve_path):
        results["cves"] = pd.read_csv(cve_path)
    
    # Load Correlated Output
    correlated_path = os.path.join(OSINT_DIR, "data", "parsed", "correlated_output.json")
    if os.path.exists(correlated_path):
        with open(correlated_path, "r", encoding="utf-8") as f:
            try:
                results["correlated"] = json.load(f)
            except:
                pass
                
    # Load Reddit
    reddit_path = os.path.join(OSINT_DIR, "data", "reddit_posts.json")
    if os.path.exists(reddit_path):
        with open(reddit_path, "r", encoding="utf-8") as f:
            try:
                results["reddit"] = json.load(f)
            except:
                pass
                
    return results
