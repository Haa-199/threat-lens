
# 🛡️ ThreatLens (`AegisAI-Core`)

**AI-Powered Security Event, Log & Phishing Threat Analysis System**  
**نظام ذكي لتحليل الأحداث الأمنية والسجلات وكشف التصيد في الإيميلات والروابط**

![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python&logoColor=white)
![Domain](https://img.shields.io/badge/Domain-Cybersecurity%20%26%20Threat%20Detection-darkred)
![ML](https://img.shields.io/badge/AI%2FML-Scikit--Learn-orange)
![Framework](https://img.shields.io/badge/Mapping-MITRE%20ATT%26CK-critical)

---

## 📌 Overview | نظرة عامة

**ThreatLens** is an integrated cybersecurity analysis system designed to detect, correlate, and investigate cyber threats from a unified workflow. It combines **rule-based detection** with **supervised machine learning** to analyze host/network security events alongside suspicious emails and URLs.

**ThreatLens** هو نظام أمني متكامل يجمع بين التحليل القائم على القواعد (Rule-Based Heuristics) وتعلّم الآلة (Machine Learning) لرصد التهديدات السيبرانية، وتحليل سجلات الأحداث، وفحص الإيميلات والروابط المشبوهة للكشف عن محاولات التصيد والاختراق.

---

## ✨ Key Features | الميزات الرئيسية

- **📊 Security Event & Log Analysis:**  
  Parses and inspects host and network logs using structured detection rules to identify anomalies and suspicious behavior patterns.
- **📧 Email & URL Phishing Detection:**  
  Evaluates email structures, metadata, and URLs using a supervised machine learning ensemble (Decision Tree & KNN) paired with heuristic checks to flag phishing attempts.
- **🎯 MITRE ATT&CK Mapping & Risk Scoring:**  
  Maps detected indicators to **MITRE ATT&CK** tactics and techniques while calculating severity scores to prioritize incident triage.
- **🧾 Structured Threat Reporting:**  
  Generates clear, organized analysis outputs to support SOC triage and digital forensics documentation.

---

## 🛠️ Tech Stack | التقنيات المستخدمة

- **Language:** Python 3.12
- **Machine Learning & Data Analysis:** Scikit-Learn, Pandas, NumPy
- **Detection Logic:** Rule-Based Heuristics & Supervised Classification Models
- **Version Control:** Git & GitHub

---

## 🚀 Getting Started | طريقة التشغيل

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/Haa-199/threat-lens.git](https://github.com/Haa-199/threat-lens.git)
   cd threat-lens

```

2. **Create and activate a virtual environment:**
```bash
python -m venv .venv
# On Windows:
.venv\Scripts\activate
# On Linux/macOS:
source .venv/bin/activate

```


3. **Install dependencies:**
```bash
pip install -r requirements.txt

```


4. **Run the system:**
```bash
python main.py

```


*(Replace `main.py` with your primary entry script name if different.)*

---

## ⚠️ Disclaimer | إخلاء مسؤولية

This project is developed for **educational, defensive cybersecurity, and authorized threat analysis purposes only**.

```
