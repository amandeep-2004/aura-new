from docx import Document
from docx.shared import Pt, Inches, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
import re

doc = Document()

# --- Styles ---
style = doc.styles['Normal']
font = style.font
font.name = 'Calibri'
font.size = Pt(11)

def add_heading(text, level=1):
    h = doc.add_heading(text, level=level)
    for run in h.runs:
        run.font.color.rgb = RGBColor(0, 51, 102)

def add_bold_para(text):
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.bold = True
    run.font.size = Pt(11)
    return p

def add_para(text):
    p = doc.add_paragraph(text)
    p.paragraph_format.space_after = Pt(6)
    return p

def add_bullet(text, bold_prefix=None):
    p = doc.add_paragraph(style='List Bullet')
    if bold_prefix:
        run = p.add_run(bold_prefix)
        run.bold = True
        p.add_run(text)
    else:
        p.add_run(text)
    return p

def add_table(headers, rows):
    table = doc.add_table(rows=1+len(rows), cols=len(headers))
    table.style = 'Light Grid Accent 1'
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr_cells = table.rows[0].cells
    for i, h in enumerate(headers):
        hdr_cells[i].text = h
        for p in hdr_cells[i].paragraphs:
            for run in p.runs:
                run.bold = True
                run.font.size = Pt(10)
    for r_idx, row in enumerate(rows):
        row_cells = table.rows[r_idx+1].cells
        for c_idx, val in enumerate(row):
            row_cells[c_idx].text = str(val)
            for p in row_cells[c_idx].paragraphs:
                for run in p.runs:
                    run.font.size = Pt(10)
    doc.add_paragraph()

def add_qa(q, a):
    p = doc.add_paragraph()
    run = p.add_run("Q: " + q)
    run.bold = True
    run.font.color.rgb = RGBColor(153, 0, 0)
    run.font.size = Pt(11)
    doc.add_paragraph(a).paragraph_format.space_after = Pt(8)

# ===================== DOCUMENT CONTENT =====================

# TITLE PAGE
title = doc.add_heading('AURA — Complete Study Guide', level=0)
for run in title.runs:
    run.font.color.rgb = RGBColor(0, 51, 102)
doc.add_heading('For External Examination & Viva Preparation', level=2)

add_para("Project Title: AURA: Adaptive Unified Response Agent for Intelligent Cyber Defense")
add_para("Team Members: Abhinav Anil K, Abin Raj M K, Amandeep S, Anaswara KS, Aswanth S")
add_para("Guide: Prof. Soubhagya V N (Assistant Professor)")
add_para("Institution: Department of Computer Science, Government College of Engineering Kannur")
add_para("Date: May 2026")

doc.add_page_break()

# ===================== PART 1 =====================
add_heading("PART 1: PROJECT OVERVIEW", 1)

add_qa("What is AURA in one sentence?",
       "AURA is a layered cybersecurity framework that uses a Random Forest AI model to detect network attacks AND actively blocks them using native OS firewalls, while independently providing global threat intelligence from open sources — all through a single Streamlit dashboard.")

add_qa("What does AURA stand for?",
       "Adaptive Unified Response Agent for Intelligent Cyber Defense.")

add_qa("What type of system is AURA?",
       "AURA is an Intrusion Prevention System (IPS). It started as an IDS (Intrusion Detection System) but was upgraded to an IPS because it doesn't just detect threats — it actively blocks them.")

add_qa("What is the difference between IDS and IPS?", "")
add_table(["Feature", "IDS (Detection)", "IPS (Prevention)"],
          [["Action", "Only monitors and alerts", "Monitors, alerts, AND blocks"],
           ["Response", "Passive — needs human", "Active — auto-blocks threats"],
           ["Speed", "Delayed (human bottleneck)", "Instant (machine-speed)"],
           ["Example", "Alert: Suspicious IP found", "Blocked IP via netsh"]])

# ===================== PART 2 =====================
add_heading("PART 2: THE PROBLEM WE ARE SOLVING", 1)

add_qa("What is the core problem?", "Traditional cybersecurity systems have four critical flaws:")
add_bullet("They are passive (IDS only): ", "1. ")
add_para("They flag threats but do nothing. A human analyst must manually block each attacker, causing delays of hours.")
add_bullet("They can't detect new attacks: ", "2. ")
add_para("Signature-based systems only know attacks they've seen before. Zero-day attacks slip through.")
add_bullet("Alert Fatigue: ", "3. ")
add_para("They generate thousands of alerts daily. Analysts get overwhelmed and start ignoring real threats.")
add_bullet("No external context: ", "4. ")
add_para("They analyze packets in isolation without knowing the broader global threat landscape.")

add_qa("How does AURA solve these problems?", "")
add_table(["Problem", "AURA's Solution"],
          [["Passive detection", "Active IPS with OS-Agnostic Firewall Engine"],
           ["Can't detect new attacks", "AI/ML-based detection using Random Forest"],
           ["Alert Fatigue", "Two-Tier False-Positive Mitigation System"],
           ["No external context", "Independent OSINT Harvester (Layer 2)"]])

# ===================== PART 3 =====================
add_heading("PART 3: SYSTEM ARCHITECTURE", 1)
add_bold_para("This is the most important section. Know this inside-out.")

add_qa("Describe the architecture of AURA.",
       "AURA uses a Layered Architecture with strict separation of concerns. There are exactly two independent layers plus a unified dashboard.")

add_bold_para("Layer 1: AI-Based IDS & Active Prevention")
add_bullet("Accepts input via Offline CSV Upload OR Live Network Capture")
add_bullet("Processes through Random Forest Model (78 features, F1: 0.9987)")
add_bullet("Applies Two-Tier Confidence Layering (≥90%: Auto Block | 70-89%: Queue)")
add_bullet("Executes OS-Agnostic Firewall Engine (netsh/iptables/pfctl)")

add_bold_para("Layer 2: OSINT Threat Intelligence")
add_bullet("Harvests from CISA KEV, GitHub PoCs, Reddit Feeds")
add_bullet("Performs CVE Extraction → IOC Parsing → Threat Correlation")
add_bullet("Completely independent — NEVER influences Layer 1 mathematically")

add_bold_para("Unified Streamlit Dashboard")
add_bullet("Presents both layers side-by-side for human analyst correlation")
add_bullet("Features: Live Traffic | Active Prevention Status | Threat Intelligence | Suspicious IPs")

add_qa("Why 'strict separation'? Why don't Layer 1 and Layer 2 talk to each other?",
       "Other systems combine IDS + OSINT scores mathematically (e.g., Score_total = α×Score_IDS + β×Score_OSINT). This creates a 'black box' — nobody can tell WHY an IP was blocked. AURA keeps them separate so every decision is fully traceable and explainable. Benefits: (1) Each layer can be tested independently. (2) No error propagation. (3) Full explainability. (4) If one layer fails, the other continues.")

# ===================== PART 4 =====================
doc.add_page_break()
add_heading("PART 4: LAYER 1 — AI-BASED IDS & ACTIVE PREVENTION", 1)

add_heading("4.1 The Dataset: CICIDS2017", 2)
add_qa("What dataset did you use and why?",
       "We used the Canadian Institute for Cybersecurity Intrusion Detection Systems 2017 (CICIDS2017) dataset — the most widely used benchmark in intrusion detection research.")

add_table(["Fact", "Value"],
          [["Total samples", "2,827,876"],
           ["Features", "78 statistical flow features"],
           ["Classes", "15 (1 benign + 14 attack types)"],
           ["Training set", "90% (2,545,088 samples)"],
           ["Test set", "10% (282,788 samples)"],
           ["Cross-validation", "5-fold"]])

add_para("Why CICIDS2017? (1) Most widely used benchmark. (2) Contains realistic benign + attack traffic. (3) Covers modern attacks: DDoS, DoS, Brute Force, Web Attacks, Infiltration, Botnet, Port Scan, Heartbleed. (4) Each flow has 78 pre-extracted features. (5) Fully labeled for supervised learning.")

add_bold_para("IMPORTANT: Class Imbalance!")
add_para("BENIGN alone is 80.32% of the dataset. Heartbleed has only 11 samples. Web Attack – Sql Injection has only 21 samples. This is a MASSIVE class imbalance problem that directly influenced our model choice.")

add_heading("4.2 Data Preprocessing", 2)
add_bullet("Missing Value Handling: ", "1. ")
add_para("Removed records with missing or infinite values.")
add_bullet("Feature Selection: ", "2. ")
add_para("Dropped redundant, constant-value, and near-zero variance features.")
add_bullet("Normalization: ", "3. ")
add_para("Standard Scaling (zero mean, unit variance).")
add_bullet("Label Encoding: ", "4. ")
add_para("Converted categorical attack labels to numeric form.")

add_heading("4.3 Cross-Validation: 5-Fold", 2)
add_para("The 90% training set is divided into 5 equal folds. Each fold takes a turn as the validation set while the other 4 are used for training. Final score = mean of all 5 fold scores. This proves our results aren't just lucky — the model generalizes consistently.")

add_heading("4.4 Machine Learning Models", 2)

add_bold_para("MODEL 1: Random Forest (PRIMARY — Selected Model)")
add_table(["Metric", "Value"],
          [["Overall Accuracy", "99.93%"],
           ["Weighted F1-Score", "0.9987"],
           ["Macro Precision", "0.94"],
           ["Macro Recall", "0.87"],
           ["ROC AUC (BENIGN)", "1.00"]])

add_para("Why Random Forest won: (1) Captures non-linear relationships in network traffic. (2) Ensemble of 100 trees reduces variance. (3) class_weight='balanced' handles severe imbalance. (4) Provides feature importance scores for explainability.")
add_para("Top features: Destination Port, Init_Win_bytes_backward, Max Packet Length, min_seg_size_forward, Flow Duration.")

add_bold_para("MODEL 2: Logistic Regression (Baseline) — F1: 0.9759 (~97.6%)")
add_para("Performed well because the 78 features are well-engineered and 2.8M samples help even linear models. Not selected because it cannot capture non-linear feature interactions.")

add_bold_para("MODEL 3: LightGBM (Underperformer) — F1: 0.9360 (~93.6%)")
add_para("Underperformed due to: (1) Hyperparameter sensitivity. (2) No class weighting applied. (3) DoS GoldenEye AUC = 0.50 — literally random chance!")

add_heading("4.5 The Active IPS", 2)

add_bold_para("Component 1: OS-Agnostic Firewall Engine")
add_para("A Python module detects the host OS and generates the exact native firewall command: netsh (Windows), iptables (Linux), pfctl (macOS). Works on ANY operating system automatically.")

add_bold_para("Component 2: Two-Tier False-Positive Mitigation (MEMORIZE THIS)")
add_table(["Tier", "Confidence", "Action", "Why"],
          [["Tier 1", "≥ 90.0%", "AUTOMATIC BLOCK", "High confidence = definitely attack"],
           ["Tier 2", "70.0% – 89.9%", "SUSPICIOUS QUEUE", "Medium = might be false positive"],
           ["Below", "< 70.0%", "NO ACTION", "Low confidence = probably benign"]])

add_bold_para("Component 3: Whitelisting Architecture")
add_para("Hardcoded IPs that can NEVER be blocked: 127.0.0.1 (localhost), 192.168.x.x (local network), 10.x.x.x (private network). These are critical internal addresses — blocking them would crash the network.")

# ===================== PART 5 =====================
doc.add_page_break()
add_heading("PART 5: LAYER 2 — OSINT THREAT INTELLIGENCE", 1)

add_table(["Source", "What It Provides", "Example"],
          [["CISA KEV", "Confirmed exploited vulnerabilities", "CVE-2021-44228 is being exploited"],
           ["GitHub", "Proof-of-Concept exploit code", "PoC for CVE-2026-5000 published"],
           ["Reddit", "Community discussions", "Researchers report new RCE in Apache"]])

add_para("Processing: (1) CVE Extraction — identifies CVE IDs with severity ratings. (2) IOC Parsing — extracts malicious IPs, domains, file hashes. (3) Threat Correlation — maps CVEs/IOCs to known attack patterns.")
add_bold_para("OSINT NEVER influences the AI prediction. This is the core design principle.")

# ===================== PART 6 =====================
add_heading("PART 6: TECHNOLOGY STACK", 1)
add_table(["Component", "Technology"],
          [["Language", "Python 3.10"],
           ["ML Framework", "Scikit-learn (Random Forest)"],
           ["Dataset", "CICIDS2017"],
           ["Data Processing", "Pandas, NumPy"],
           ["Visualization", "Matplotlib, Seaborn"],
           ["Frontend", "Python Streamlit"],
           ["Packet Capture", "Scapy"],
           ["Active IPS", "netsh / iptables / pfctl"],
           ["OSINT", "Native Python API requests"],
           ["Cross-Validation", "Scikit-learn StratifiedKFold"],
           ["Training Platform", "Google Colab (NVIDIA Tesla T4)"]])

# ===================== PART 7 =====================
add_heading("PART 7: SDG MAPPING", 1)
add_bullet("SDG 4 (Quality Education): ", "")
add_para("AURA serves as an educational platform with its modular, explainable design.")
add_bullet("SDG 9 (Industry, Innovation & Infrastructure): ", "")
add_para("Applies advanced ML and OSINT to build resilient digital infrastructure.")
add_bullet("SDG 16 (Peace, Justice & Strong Institutions): ", "")
add_para("Strengthens organizations' ability to protect digital assets with transparent analysis.")

# ===================== PART 8 =====================
add_heading("PART 8: LIMITATIONS", 1)
add_bullet("Trained on CICIDS2017 benchmark (2017 data), not live production traffic.")
add_bullet("Dataset age — modern attacks may have different characteristics.")
add_bullet("No score fusion — deliberate, but means no automated cross-layer prioritization.")
add_bullet("OSINT depends on external source availability (Reddit, GitHub, CISA).")

# ===================== PART 9 =====================
add_heading("PART 9: FUTURE SCOPE", 1)
add_bullet("Score Fusion Engine with explainable logic arrays")
add_bullet("LLM-Assisted Reporting (Mistral for human-readable incident reports)")
add_bullet("Adaptive Honeypots (Docker/Cowrie based on OSINT trends)")
add_bullet("Deep Learning Hybrid (CNN/LSTM only on Suspicious Queue)")
add_bullet("SHAP/LIME Explainability for per-prediction insights")
add_bullet("Federated Learning across organizations")
add_bullet("SIEM Integration for enterprise deployment")

# ===================== PART 10 =====================
doc.add_page_break()
add_heading("PART 10: LIKELY VIVA QUESTIONS & ANSWERS", 1)

add_qa("Why two layers instead of one unified system?",
       "Separation of concerns. Each layer is independently testable, improvable, and explainable. If we fused them, a wrong OSINT feed could corrupt the AI's predictions. Keeping them separate prevents error propagation.")

add_qa("Why not use Deep Learning (CNN/LSTM)?",
       "Three reasons: (1) They are 'black boxes' — can't explain WHY they blocked an IP. (2) High inference latency causes packet queue overflow. (3) Random Forest achieved 99.87% F1 — no room for meaningful improvement.")

add_qa("What happens if the OSINT module goes down?",
       "Layer 1 (IDS + IPS) continues working perfectly. The layers are completely independent. The dashboard shows 'OSINT unavailable' while detection and blocking continue uninterrupted.")

add_qa("How is AURA different from Snort/Suricata?",
       "Snort/Suricata are signature-based (match known patterns). AURA uses ML-based anomaly detection (can detect unknown/zero-day attacks). Plus AURA has built-in OSINT enrichment and Two-Tier mitigation that Snort lacks.")

add_qa("Why Random Forest over XGBoost?",
       "Random Forest achieved the highest F1-score (0.9987). Its class_weight='balanced' feature handled the severe 80% BENIGN class imbalance more effectively than XGBoost's default settings.")

add_qa("How do you handle the 80% class imbalance?",
       "Two methods: (1) class_weight='balanced' in Random Forest automatically upweights minority classes. (2) Stratified sampling during train-test split preserves class proportions.")

add_qa("What is the worst-performing class and why?",
       "Web Attack – XSS with F1-score of 0.36. Only 652 total samples (65 in test set). Too few samples for the model to learn reliable patterns. This is a dataset limitation, not a model limitation.")

add_qa("Why is weighted F1 so different from macro F1?",
       "Weighted F1 (0.9987) weights each class by its sample count. BENIGN (80%) is classified perfectly, dominating the weighted score. Macro F1 (0.90) gives equal weight to all 15 classes, so poor performance on rare classes pulls it down.")

add_qa("What if the system blocks a legitimate user?",
       "Three safeguards: (1) Whitelisting ensures internal subnets are NEVER blocked. (2) Tier 2 queues medium-confidence predictions for human review. (3) Only ≥90% confidence triggers automatic blocks.")

add_qa("Why 90% as the blocking threshold?",
       "90% represents very high model confidence. Below this, false positive risk increases significantly. The 70-89.9% 'suspicious zone' catches edge cases for human judgment. Below 70%, the model is too uncertain to act.")

add_qa("Why Streamlit instead of React/Flask?",
       "Single language (Python), rapid prototyping, native scikit-learn integration, and built-in session state for tracking blocked IPs. No JavaScript needed.")

add_qa("What is the innovation in this project?",
       "Three innovations: (1) Strict layer separation — no score fusion, full explainability. (2) OS-Agnostic Firewall Engine — works on Windows, Linux, macOS automatically. (3) Two-Tier False-Positive Mitigation — prevents blind automated blocking.")

add_qa("Can AURA be deployed in a real enterprise?",
       "Current version is a research prototype. For enterprise: needs SIEM integration, live production traffic testing, updated training data, and dashboard security hardening.")

# ===================== GLOSSARY =====================
doc.add_page_break()
add_heading("GLOSSARY OF KEY TERMS", 1)
add_table(["Term", "Definition"],
          [["IDS", "Intrusion Detection System — monitors and alerts"],
           ["IPS", "Intrusion Prevention System — monitors, alerts, AND blocks"],
           ["OSINT", "Open Source Intelligence — publicly available threat data"],
           ["CVE", "Common Vulnerabilities and Exposures — standardized vulnerability ID"],
           ["IOC", "Indicator of Compromise — evidence of breach (IP, hash, domain)"],
           ["CICIDS2017", "Benchmark intrusion detection dataset"],
           ["Random Forest", "Ensemble of decision trees using bagging"],
           ["LightGBM", "Gradient boosting framework"],
           ["F1-Score", "Harmonic mean of Precision and Recall"],
           ["Precision", "TP / (TP + FP) — avoiding false alarms"],
           ["Recall", "TP / (TP + FN) — catching all attacks"],
           ["AUC-ROC", "Area Under Receiver Operating Characteristic Curve"],
           ["Cross-Validation", "Repeated splits to test generalization"],
           ["Whitelisting", "Pre-approved IPs that can never be blocked"],
           ["CISA KEV", "Known Exploited Vulnerabilities catalog"],
           ["Bagging", "Bootstrap Aggregating — training on random subsets"],
           ["netsh", "Windows native firewall CLI tool"],
           ["iptables", "Linux native firewall CLI tool"],
           ["Streamlit", "Python web framework for dashboards"],
           ["Scapy", "Python packet manipulation library"]])

# SAVE
doc.save(r"c:\Users\amand\OneDrive\Desktop\AURA\AURA_Study_Guide.docx")
print("SUCCESS: Study guide saved as AURA_Study_Guide.docx")
