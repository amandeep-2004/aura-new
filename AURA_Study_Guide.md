# AURA — Complete Study Guide for External Examination

**Project Title:** AURA: Adaptive Unified Response Agent for Intelligent Cyber Defense  
**Team Members:** Abhinav Anil K, Abin Raj M K, Amandeep S, Anaswara KS, Aswanth S  
**Guide:** Prof. Soubhagya V N (Assistant Professor)  
**Institution:** Department of Computer Science, Government College of Engineering Kannur  
**Date:** May 2026

---

## PART 1: PROJECT OVERVIEW (The "Elevator Pitch")

### Q: What is AURA in one sentence?
AURA is a layered cybersecurity framework that uses a Random Forest AI model to detect network attacks AND actively blocks them using native OS firewalls, while independently providing global threat intelligence from open sources — all through a single Streamlit dashboard.

### Q: What does AURA stand for?
**A**daptive **U**nified **R**esponse **A**gent for Intelligent Cyber Defense.

### Q: What type of system is AURA?
AURA is an **Intrusion Prevention System (IPS)**. It started as an IDS (Intrusion Detection System) but was upgraded to an IPS because it doesn't just detect threats — it actively blocks them.

### Q: What is the difference between IDS and IPS?
| Feature | IDS (Detection) | IPS (Prevention) |
|---|---|---|
| Action | Only monitors and alerts | Monitors, alerts, AND blocks |
| Response | Passive — needs human to act | Active — auto-blocks threats |
| Speed | Delayed (human bottleneck) | Instant (machine-speed) |
| Example | "Alert: Suspicious IP found" | "Blocked IP 192.168.1.50 via netsh" |

AURA is an **IPS** because it automatically generates firewall commands to block attackers.

---

## PART 2: THE PROBLEM WE ARE SOLVING

### Q: What is the core problem?
Traditional cybersecurity systems have **four critical flaws:**

1. **They are passive (IDS only):** They flag threats but do nothing. A human analyst must manually block each attacker, causing delays of hours.
2. **They can't detect new attacks:** Signature-based systems only know attacks they've seen before. Zero-day attacks slip through.
3. **Alert Fatigue:** They generate thousands of alerts daily. Analysts get overwhelmed and start ignoring real threats.
4. **No external context:** They analyze packets in isolation. They don't know that a specific vulnerability is being actively exploited worldwide RIGHT NOW.

### Q: How does AURA solve these problems?
| Problem | AURA's Solution |
|---|---|
| Passive detection | Active IPS with OS-Agnostic Firewall Engine |
| Can't detect new attacks | AI/ML-based detection using Random Forest |
| Alert Fatigue | Two-Tier False-Positive Mitigation System |
| No external context | Independent OSINT Harvester (Layer 2) |

---

## PART 3: SYSTEM ARCHITECTURE (Most Important!)

### Q: Describe the architecture of AURA.
AURA uses a **Layered Architecture** with **strict separation of concerns**. There are exactly **two independent layers** plus a **unified dashboard**.

```
┌─────────────────────────────────────────────────────┐
│              LAYER 1: AI-Based IDS & IPS            │
│  ┌──────────────┐    ┌──────────────────┐           │
│  │ Offline CSV   │    │ Live Network     │           │
│  │ Upload        │    │ Capture          │           │
│  └──────┬───────┘    └────────┬─────────┘           │
│         └──────────┬──────────┘                     │
│         ┌──────────▼──────────┐                     │
│         │ Random Forest Model │                     │
│         │ (78 features, F1:   │                     │
│         │  0.9987)            │                     │
│         └──────────┬──────────┘                     │
│         ┌──────────▼──────────┐                     │
│         │ Two-Tier Confidence │                     │
│         │ >=90%: Auto Block   │                     │
│         │ 70-89%: Queue       │                     │
│         └──────────┬──────────┘                     │
│         ┌──────────▼──────────┐                     │
│         │ OS-Agnostic Firewall│                     │
│         │ (netsh/iptables)    │                     │
│         └─────────────────────┘                     │
└─────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────┐
│           LAYER 2: OSINT Threat Intelligence        │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐            │
│  │ CISA KEV │ │ GitHub   │ │ Reddit   │            │
│  │          │ │ PoCs     │ │ Feeds    │            │
│  └────┬─────┘ └────┬─────┘ └────┬─────┘            │
│       └─────────────┼───────────┘                   │
│            ┌────────▼────────┐                      │
│            │ OSINT Harvester │                      │
│            │ (CVE Extraction,│                      │
│            │  IOC Parsing,   │                      │
│            │  Correlation)   │                      │
│            └─────────────────┘                      │
└─────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────┐
│           UNIFIED STREAMLIT DASHBOARD               │
│  (Live Traffic | Active Prevention | OSINT | Queue) │
└─────────────────────────────────────────────────────┘
```

### Q: Why "strict separation"? Why don't Layer 1 and Layer 2 talk to each other?
This is a **KEY DESIGN DECISION**. Here's why:

**The problem with score fusion:**
Other systems combine IDS + OSINT scores mathematically like:
`Score_total = α × Score_IDS + β × Score_OSINT`

This creates a **"black box"** — when the system blocks an IP, nobody can tell if it was blocked because the AI flagged it or because OSINT flagged it. Analysts lose trust in the system.

**AURA's approach:**
- Layer 1 predicts threats based ONLY on network traffic patterns.
- Layer 2 fetches OSINT data ONLY from external sources.
- They NEVER influence each other mathematically.
- Both outputs are shown **side-by-side** on the dashboard.
- The **human analyst** makes the final correlation.

**Benefits:**
1. Each layer can be tested and improved independently.
2. No error propagation between layers.
3. Every decision is fully explainable and traceable.
4. If one layer fails, the other continues working perfectly.

---

## PART 4: LAYER 1 — AI-BASED IDS & ACTIVE PREVENTION

### 4.1 The Dataset: CICIDS2017

**Q: What dataset did you use and why?**
We used the **Canadian Institute for Cybersecurity Intrusion Detection Systems 2017 (CICIDS2017)** dataset.

**Key Facts:**
- **Total samples (after preprocessing):** 2,827,876
- **Number of features:** 78 statistical flow features
- **Number of classes:** 15 (1 benign + 14 attack types)
- **Created by:** Canadian Institute for Cybersecurity
- **Generated over:** 5-day period simulating realistic network traffic

**Why CICIDS2017?**
1. It's the **most widely used benchmark** in intrusion detection research.
2. Contains **realistic traffic** — both benign background and real attack simulations.
3. Covers **modern attack types**: DDoS, DoS variants, Brute Force, Web Attacks, Infiltration, Botnet, Port Scan, Heartbleed.
4. Each flow has **78 pre-extracted statistical features** from CICFlowMeter.
5. **Fully labeled** — perfect for supervised learning.

**The 15 Traffic Classes:**
| Class | Sample Count | Percentage |
|---|---|---|
| BENIGN | 2,271,320 | 80.32% |
| DoS Hulk | 230,124 | 8.14% |
| PortScan | 158,804 | 5.62% |
| DDoS | 128,025 | 4.53% |
| DoS GoldenEye | 10,293 | 0.36% |
| FTP-Patator | 7,935 | 0.28% |
| SSH-Patator | 5,897 | 0.21% |
| DoS slowloris | 5,796 | 0.20% |
| DoS Slowhttptest | 5,499 | 0.19% |
| Bot | 1,956 | 0.07% |
| Web Attack – Brute Force | 1,507 | 0.05% |
| Web Attack – XSS | 652 | 0.02% |
| Infiltration | 36 | <0.01% |
| Web Attack – Sql Injection | 21 | <0.01% |
| Heartbleed | 11 | <0.01% |

**IMPORTANT:** Notice how imbalanced this dataset is! BENIGN alone is 80%. Heartbleed has only 11 samples. This is a MASSIVE class imbalance problem.

### 4.2 Data Preprocessing

**Q: What preprocessing steps did you perform?**

1. **Missing Value Handling:** Removed records with missing or infinite values (they destabilize training).
2. **Feature Selection:** Dropped redundant, constant-value, and near-zero variance features.
3. **Normalization:** Applied Standard Scaling (zero mean, unit variance) so features with larger magnitudes don't dominate.
4. **Label Encoding:** Converted categorical attack labels (e.g., "DDoS", "BENIGN") to numeric form.

### 4.3 Train-Test Split

**Q: How did you split the data?**
- **90% Training Set** (2,545,088 samples) — used for training and cross-validation.
- **10% Test Set** (282,788 samples) — completely held out, NEVER seen during training.
- Split performed using **stratified sampling** (preserves class distribution in both sets).

**Q: Why 90/10 instead of 80/20?**
With 2.8 million samples, even 10% gives us 282,788 test samples — more than enough for reliable evaluation. The extra 10% in training helps the model learn rare minority class patterns better.

### 4.4 Cross-Validation: 5-Fold

**Q: What is 5-Fold Cross-Validation and why did you use it?**

The 90% training set is divided into 5 equal folds:
- Iteration 1: Train on Folds 2-5, validate on Fold 1
- Iteration 2: Train on Folds 1,3-5, validate on Fold 2
- ... and so on for all 5 iterations.

The final score = **mean of all 5 fold scores**.

**Why?** To ensure our results aren't just lucky. If the model scores 99.87% on ONE split, maybe it was a lucky split. But if it scores 99.87% consistently across ALL 5 folds, that proves genuine generalization.

### 4.5 Machine Learning Models

**Q: Which models did you evaluate?**
Three models: **Random Forest**, **LightGBM**, and **Logistic Regression**.

**Q: Why these three specifically?**
- **Random Forest:** Ensemble of decision trees. Best for imbalanced tabular data.
- **LightGBM:** Gradient boosting. Known for speed on large datasets.
- **Logistic Regression:** Linear baseline to prove that our problem genuinely needs complex models.

---

#### MODEL 1: Random Forest (PRIMARY — Selected Model)

**Q: What is Random Forest?**
An **ensemble learning** method that builds **100 independent decision trees**, each trained on a different random subset of the data (called "bagging"). Final prediction = majority vote of all 100 trees.

**Q: Why was Random Forest selected as the primary model?**

| Metric | Value |
|---|---|
| Overall Accuracy | 99.93% |
| Weighted F1-Score | 0.9987 |
| Macro Precision | 0.94 |
| Macro Recall | 0.87 |

**Four reasons it won:**
1. **Non-linear relationships:** Network attacks involve complex feature interactions (packet size + timing + flags together). Trees capture this naturally.
2. **Ensemble advantage:** 100 trees reduce variance. More stable than any single tree.
3. **Class imbalance handling:** Using `class_weight="balanced"`, it automatically gives higher importance to rare classes (like Heartbleed with only 11 samples).
4. **Feature importance:** Random Forest tells us WHICH features matter most (Destination Port was #1). This makes it **explainable**.

**Q: What are the top features?**
1. Destination Port
2. Init_Win_bytes_backward
3. Max Packet Length
4. min_seg_size_forward
5. Flow Duration

---

#### MODEL 2: Logistic Regression (Baseline)

**Q: How did Logistic Regression perform?**
- Weighted F1-Score: **0.9759 (~97.6%)**

**Q: Why did a simple linear model perform so well?**
1. The 78 CICFlowMeter features are **well-engineered** — they naturally separate many traffic classes.
2. With **2.8 million samples**, even linear models learn stable patterns.

**Q: Why wasn't it selected?**
It **cannot capture non-linear interactions**. For example, a specific combination of packet size AND timing AND port might indicate an attack, but Logistic Regression can only look at each feature independently.

---

#### MODEL 3: LightGBM (Underperformer)

**Q: How did LightGBM perform?**
- Weighted F1-Score: **0.9360 (~93.6%)**

**Q: Why did LightGBM perform WORSE than even Logistic Regression?**
This was surprising. Three reasons:
1. **Hyperparameter sensitivity:** LightGBM needs very careful tuning (learning rate, num_leaves, min_child_samples). Our configuration wasn't optimal.
2. **No class weighting:** Without explicit `class_weight="balanced"`, it over-focused on the 80% BENIGN class and ignored rare attacks.
3. **DoS GoldenEye AUC = 0.50:** This means LightGBM was literally performing at **random chance** for this attack type!

---

### 4.6 The Active IPS (Prevention Engine)

**Q: How does AURA actually BLOCK attackers?**

Three components work together:

#### Component 1: OS-Agnostic Firewall Engine
A Python module that:
1. Detects the host OS (Windows/Linux/macOS)
2. Generates the exact native firewall command:
   - **Windows:** `netsh advfirewall firewall add rule name="AURA_BLOCK" dir=in action=block remoteip=<IP>`
   - **Linux:** `iptables -A INPUT -s <IP> -j DROP`
   - **macOS:** `pfctl` rules

**Q: Why "OS-Agnostic"?**
Because AURA works on ANY operating system. It doesn't hardcode one firewall tool — it detects the OS at runtime and picks the right command.

#### Component 2: Two-Tier False-Positive Mitigation

**This is CRITICAL. Memorize this.**

| Tier | Confidence Range | Action | Why |
|---|---|---|---|
| Tier 1 | ≥ 90.0% | AUTOMATIC BLOCK | High confidence = definitely an attack |
| Tier 2 | 70.0% – 89.9% | SUSPICIOUS QUEUE | Medium confidence = might be false positive, let human review |
| Below | < 70.0% | NO ACTION | Low confidence = probably benign |

**Q: Why do we need two tiers?**
Imagine a video streaming server sending huge packets rapidly. The AI might flag it as a DDoS attack with 75% confidence. Without Tier 2, that server would be automatically blocked, cutting off legitimate service. Tier 2 puts it in a review queue instead, preventing this disaster.

#### Component 3: Whitelisting Architecture
Hardcoded IP subnets that can NEVER be blocked:
- `127.0.0.1` (localhost)
- `192.168.x.x` (local network)
- `10.x.x.x` (private network)

**Q: Why hardcoded?**
These are critical internal addresses. Blocking them would crash the entire network. No AI confidence score should ever override this protection.

### 4.7 Live Network Demonstration Engine

**Q: How does the live capture work?**
1. User clicks "Listen to Live Network" on the Streamlit dashboard.
2. The system spawns `realtime_capture.py` as a **managed subprocess**.
3. An environment variable `AURA_TIMEOUT` controls capture duration.
4. Raw packets are sniffed from the network interface.
5. Packets are converted into the same 78 statistical features.
6. Random Forest predicts on these live features in real-time.
7. If prediction confidence ≥ 90%, firewall block is triggered instantly.

---

## PART 5: LAYER 2 — OSINT THREAT INTELLIGENCE

### Q: What is OSINT?
**Open Source Intelligence** — publicly available information about cybersecurity threats.

### Q: What sources does AURA harvest from?

| Source | What It Provides | Example |
|---|---|---|
| **CISA KEV** | Confirmed actively exploited vulnerabilities | "CVE-2021-44228 (Log4Shell) is being exploited in the wild" |
| **GitHub** | Proof-of-Concept exploit code repositories | "PoC code for CVE-2026-5000 was published 2 hours ago" |
| **Reddit** | Community discussions from r/netsec, r/cybersecurity | "Researchers report new RCE in Apache Struts" |

### Q: What processing does the OSINT module perform?
1. **CVE Extraction:** Identifies CVE identifiers (e.g., CVE-2026-5000) and links them to severity ratings.
2. **IOC Parsing:** Extracts Indicators of Compromise — malicious IPs, domain names, file hashes.
3. **Threat Correlation:** Maps extracted CVEs/IOCs to known attack patterns.

### Q: Does OSINT influence the AI prediction?
**NO. Absolutely not.** This is the most important design principle. The OSINT module is purely informational. It provides context for the human analyst but NEVER changes the Random Forest's confidence score.

---

## PART 6: THE STREAMLIT DASHBOARD

### Q: Why Streamlit instead of React/Flask?
- **Single language:** Everything stays in Python (no JavaScript needed).
- **Rapid prototyping:** Build interactive UI in hours, not weeks.
- **Native Python integration:** Directly imports scikit-learn models, pandas dataframes.
- **Built-in state management:** Session state handles blocked IPs, prediction logs naturally.

### Q: What are the dashboard features?

1. **Dual-Input Mode:** Toggle between "Upload Offline CSV" and "Live Network Capture".
2. **Prediction Results Table:** Shows each flow with its predicted label and confidence score.
3. **Active Prevention Panel (Red Banner):** Displays blocked IPs and the exact firewall commands executed.
4. **Suspicious IPs Queue (Yellow Banner):** Shows IPs in the 70-89.9% range awaiting human review.
5. **OSINT Harvester Tab:** Independent CVE search and Reddit intelligence crawler.

---

## PART 7: TECHNOLOGY STACK

| Component | Technology |
|---|---|
| Programming Language | Python 3.10 |
| ML Framework | Scikit-learn (Random Forest) |
| Other ML | LightGBM, XGBoost (for comparison) |
| Dataset | CICIDS2017 |
| Data Processing | Pandas, NumPy |
| Visualization | Matplotlib, Seaborn |
| Frontend | Python Streamlit |
| Packet Capture | Scapy |
| Active IPS | netsh (Windows), iptables (Linux), pfctl (macOS) |
| OSINT | Native Python API requests, web scrapers |
| Cross-Validation | Scikit-learn StratifiedKFold |
| Data Storage | JSON, CSV |
| Training Platform | Google Colab (NVIDIA Tesla T4 GPU) |

---

## PART 8: KEY METRICS TO MEMORIZE

### Random Forest (Primary Model)
| Metric | Value |
|---|---|
| Overall Accuracy | **99.93%** |
| Weighted F1-Score | **0.9987** |
| Macro Precision | **0.94** |
| Macro Recall | **0.87** |
| ROC AUC (BENIGN) | **1.00** |

### Model Comparison
| Model | Weighted F1-Score |
|---|---|
| **Random Forest** | **0.9987** |
| Logistic Regression | 0.9759 |
| LightGBM | 0.9360 |

### Dataset Numbers
| Fact | Number |
|---|---|
| Total samples | 2,827,876 |
| Features | 78 |
| Classes | 15 |
| Training set | 90% (2,545,088) |
| Test set | 10% (282,788) |
| Cross-validation folds | 5 |

---

## PART 9: SDG MAPPING

AURA maps to **three** Sustainable Development Goals:

### SDG 4: Quality Education
AURA serves as an educational platform. Its modular, explainable design makes it a pedagogical tool for understanding ML in cybersecurity, and the dashboard lets students explore concepts without deep technical expertise.

### SDG 9: Industry, Innovation and Infrastructure
AURA applies advanced ML and OSINT to build resilient digital infrastructure. The modular, scalable architecture can be adapted to diverse network environments.

### SDG 16: Peace, Justice and Strong Institutions
AURA strengthens organizations' ability to protect digital assets. The transparent, explainable analysis promotes accountability in cyber defense decision-making.

---

## PART 10: LIMITATIONS (Be Honest — Examiners Love This)

1. **Offline dataset:** Trained on CICIDS2017 benchmark, not live production traffic.
2. **Dataset age:** CICIDS2017 is from 2017. Modern attacks may differ.
3. **No score fusion:** Deliberate, but means no automated threat prioritization combining both layers.
4. **OSINT dependency:** Relies on Reddit/GitHub/CISA being available and updated.

---

## PART 11: FUTURE SCOPE

1. **Score Fusion Engine:** Re-explore combining IDS + OSINT scores using explainable logic.
2. **LLM-Assisted Reporting:** Use local LLMs (Mistral) to generate human-readable incident reports.
3. **Adaptive Honeypots:** Docker/Cowrie honeypots that adapt based on OSINT trends.
4. **Deep Learning Hybrid:** CNN/LSTM applied only to the "Suspicious Queue" traffic.
5. **SHAP/LIME Explainability:** Granular per-prediction explanations.
6. **Federated Learning:** Collaborative training across organizations without sharing data.
7. **SIEM Integration:** Link AURA to enterprise Security Information and Event Management platforms.

---

## PART 12: LIKELY VIVA QUESTIONS AND ANSWERS

### Architecture & Design

**Q: Why two layers instead of one unified system?**
Separation of concerns. Each layer is independently testable, improvable, and explainable. If we fused them, a wrong OSINT feed could corrupt the AI's predictions. Keeping them separate prevents error propagation.

**Q: Why not use Deep Learning (CNN/LSTM)?**
Three reasons: (1) They are "black boxes" — you can't explain WHY they blocked an IP. (2) They have high inference latency, causing packet queue overflow in real-time scenarios. (3) Random Forest achieved 99.87% F1 — there's no room for meaningful improvement.

**Q: What happens if the OSINT module goes down?**
Layer 1 (IDS + IPS) continues working perfectly. The two layers are completely independent. The dashboard simply shows "OSINT unavailable" while detection and blocking continue uninterrupted.

**Q: How is AURA different from Snort/Suricata?**
Snort/Suricata are signature-based (match known patterns). AURA uses ML-based anomaly detection (can detect unknown/zero-day attacks). Plus, AURA has built-in OSINT enrichment and a Two-Tier mitigation system that Snort lacks.

### ML & Dataset

**Q: Why Random Forest over XGBoost?**
Random Forest achieved the highest F1-score (0.9987) on our specific dataset. XGBoost was also evaluated but Random Forest's `class_weight="balanced"` feature handled the severe class imbalance (80% BENIGN) more effectively.

**Q: How do you handle the 80% class imbalance?**
Two methods: (1) `class_weight="balanced"` in Random Forest, which automatically upweights minority classes during training. (2) Stratified sampling during train-test split to preserve class proportions.

**Q: What is the worst-performing class and why?**
Web Attack – XSS with F1-score of 0.36. It has only 652 total samples (65 in the test set). With so few samples, the model cannot learn reliable patterns for this class. This is a dataset limitation, not a model limitation.

**Q: Why is weighted F1 so different from macro F1?**
Weighted F1 (0.9987) weights each class by its support (sample count). Since BENIGN (80%) is classified perfectly, it dominates the weighted score. Macro F1 (0.90) gives equal weight to all 15 classes, so the poor performance on rare classes (XSS, SQL Injection) pulls it down.

### Active IPS

**Q: What if the system blocks a legitimate user?**
Three safeguards: (1) Whitelisting ensures internal subnets (192.168.x.x, 10.x.x.x) are NEVER blocked. (2) Tier 2 queues medium-confidence predictions (70-89.9%) for human review instead of auto-blocking. (3) Only predictions with ≥90% confidence trigger automatic blocks.

**Q: Can the firewall blocks be reversed?**
Yes. The dashboard logs every firewall command executed. An administrator can manually unblock any IP by running the reverse command (e.g., `netsh advfirewall firewall delete rule name="AURA_BLOCK"`).

**Q: Why 90% as the threshold?**
90% represents very high model confidence. Below this, the risk of false positives increases significantly. The 70-89.9% "suspicious zone" catches edge cases that need human judgment. Below 70%, the model is too uncertain to act.

### OSINT

**Q: Is the OSINT data real-time?**
Yes, it fetches live data from APIs and web scrapers when the user triggers a search. However, it depends on the external sources being available and updated.

**Q: Why Reddit as an OSINT source?**
Subreddits like r/netsec and r/cybersecurity are where security researchers first discuss emerging vulnerabilities — often hours before official advisories are published. This gives AURA early-warning intelligence.

### General

**Q: What is the innovation in this project?**
Three innovations: (1) Strict layer separation — no score fusion, full explainability. (2) OS-Agnostic Firewall Engine — works on Windows, Linux, macOS automatically. (3) Two-Tier False-Positive Mitigation — prevents blind automated blocking.

**Q: Can AURA be deployed in a real enterprise?**
The current version is a research prototype. For enterprise deployment, it would need: (1) Integration with SIEM platforms. (2) Testing on live production traffic. (3) Updated training data beyond CICIDS2017. (4) Security hardening of the dashboard itself.

---

## PART 13: GLOSSARY OF KEY TERMS

| Term | Definition |
|---|---|
| **IDS** | Intrusion Detection System — monitors and alerts |
| **IPS** | Intrusion Prevention System — monitors, alerts, AND blocks |
| **OSINT** | Open Source Intelligence — publicly available threat data |
| **CVE** | Common Vulnerabilities and Exposures — standardized vulnerability ID |
| **IOC** | Indicator of Compromise — evidence of a breach (IP, hash, domain) |
| **CICIDS2017** | Benchmark intrusion detection dataset from Canadian Institute |
| **Random Forest** | Ensemble of decision trees using bagging |
| **LightGBM** | Gradient boosting framework using leaf-wise tree growth |
| **F1-Score** | Harmonic mean of Precision and Recall |
| **Precision** | True Positives / (True Positives + False Positives) |
| **Recall** | True Positives / (True Positives + False Negatives) |
| **AUC-ROC** | Area Under the Receiver Operating Characteristic Curve |
| **Cross-Validation** | Repeated train/validate splits to test generalization |
| **Stratified Sampling** | Splitting data while preserving class proportions |
| **Whitelisting** | Pre-approved IPs that can never be blocked |
| **CISA KEV** | Known Exploited Vulnerabilities catalog from US gov |
| **Bagging** | Bootstrap Aggregating — training on random subsets |
| **netsh** | Windows native firewall command-line tool |
| **iptables** | Linux native firewall command-line tool |
| **pfctl** | macOS native firewall command-line tool |
| **Streamlit** | Python web framework for data science dashboards |
| **Scapy** | Python library for packet manipulation and sniffing |

---

**END OF STUDY GUIDE**

*Study this guide thoroughly. If you understand every section, you will be able to answer any question about AURA confidently. Good luck with your external examination!*
