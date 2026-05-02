# AURA – Adaptive Unified Response Agent for Intelligent Cyber Defense

## Setup and Run Instructions

Follow the steps below to set up and run the project locally.

---

## 1. Clone the Repository

```bash
git clone https://github.com/abinrajmk8/aura.git
cd aura
```

---

## 2. Create Virtual Environment

### On Ubuntu / macOS
```bash
python3 -m venv venv
source venv/bin/activate
```

### On Windows (Command Prompt)
```bash
python -m venv venv
venv\Scripts\activate
```

### On Windows (PowerShell)
```bash
python -m venv venv
venv\Scripts\Activate.ps1
```

---

## 3. Install Dependencies

```bash
pip install -r requirements.txt
```

---

## 4. Run the Application

```bash
streamlit run app.py
```

---

## 5. Access the Application

After running the above command, open the following URL in your browser:

```
http://localhost:8501
```

---

## Project Structure (Simplified)

```
aura/
│
├── app.py                  # Main Streamlit UI
├── data/                   # Dataset files
├── models/                 # Trained models
├── utils/                  # Helper modules
├── requirements.txt        # Dependencies
└── README.md
```

---

## Notes

- Ensure Python version 3.8 or higher
- Avoid pushing large datasets to GitHub
- Always activate the virtual environment before running the project

---

## Troubleshooting

If streamlit is not found:
```bash
pip install streamlit
```

If port is already in use:
```bash
streamlit run app.py --server.port 8502
```