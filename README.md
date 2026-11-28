# Simple Network Intrusion Detection System (NIDS) Using Machine Learning

> **Final-Year Major Project | B.Tech / B.E. Computer Science & Engineering (AIML)**  
> **Domain**: Cybersecurity • Artificial Intelligence • Machine Learning • Web Applications

---

## 📌 1. Project Title & Overview

**"Simple Network Intrusion Detection System (NIDS) Using Machine Learning"**

This project is a complete, production-style, yet beginner-friendly Network Intrusion Detection System. It combines **Machine Learning (Random Forest, Decision Trees, Logistic Regression)** with a **Flask REST Backend**, an **SQLite Database**, and a responsive **Bootstrap 5 + Chart.js Security Operations Center (SOC) Dashboard**.

The system analyzes network connection flow characteristics and detects whether incoming traffic is **Normal / Benign** or a malicious **Network Intrusion / Attack** (such as *DoS/DDoS*, *Port Scan*, *Brute Force*, or *Web Attacks*), while assigning dynamic confidence and risk severity ratings (**LOW**, **MEDIUM**, **HIGH**).

---

## 🎯 2. Objectives & Problem Statement

### The Problem
Traditional signature-based Network Intrusion Detection Systems (like early Snort rule engines) struggle to detect modern, morphing, and high-frequency attack vectors. They produce high false alarm rates and require constant manual signature updating.

### The Solution
An AI-powered flow-based anomaly and classification detection engine that:
1. Extracts standardized flow attributes (e.g., packet counts, byte volumes, connection durations, error flags).
2. Uses trained Supervised Learning Classifiers to predict malicious traffic with high precision and recall.
3. Provides an interactive Web UI for **single network flow analysis**, **batch CSV upload**, **audit history logging**, and **real-time statistical monitoring**.

---

## 🏗️ 3. System Architecture & Workflow

```text
                                 [ NETWORK TRAFFIC DATA ]
                         (Single Flow Input  OR  Batch CSV Upload)
                                            │
                                            ▼
                               [ FRONTEND PRESENTATION ]
                         (Bootstrap 5 • Chart.js • JavaScript)
                                            │
                                            │ HTTP / REST API (JSON / Multipart)
                                            ▼
                                   [ FLASK BACKEND ]
                        (Input Validation • Route Handlers)
                                            │
                                            ▼
                            [ PREPROCESSING PIPELINE ]
                        (Cleaning • One-Hot Encoding • StandardScaler)
                                            │
                                            ▼
                             [ TRAINED ML CLASSIFIER ]
                        (Random Forest • 100 Trees Ensemble)
                                            │
                                ┌───────────┴───────────┐
                                ▼                       ▼
                           [ NORMAL ]             [ INTRUSION ]
                                │                       │
                                ▼                       ▼
                          Risk Level: LOW        Risk Level: HIGH
                                │              Attack Category Attribution
                                │              (DoS, Port Scan, Brute Force, Web)
                                └───────────┬───────────┘
                                            │
                                            ▼
                                 [ SQLITE DATABASE ]
                          (Audit Trail • Timestamped Logs)
                                            │
                                            ▼
                                 [ SOC DASHBOARD ]
                     (Live KPIs • Doughnut & Bar Telemetry Charts)
```

---

## 🛠️ 4. Technology Stack & Design Rationale

| Layer | Technology | Rationale & Academic Significance |
| :--- | :--- | :--- |
| **Backend Framework** | **Python & Flask** | Lightweight, modular, easy to explain during viva, native compatibility with Scikit-learn and Pandas. |
| **Machine Learning** | **Scikit-Learn & Joblib** | Industry-standard toolkit for classification algorithms, pipeline creation, and atomic model serialization. |
| **Database** | **SQLite3** | Zero-configuration, serverless, file-based database, fully ACID compliant and perfect for local academic demos. |
| **Frontend UI** | **HTML5, CSS3, Bootstrap 5** | High-contrast dark SOC theme, responsive layout across laptops/tablets, no complex node build steps needed. |
| **Data Visualization**| **Chart.js** | Interactive HTML5 canvas charts for traffic breakdown, attack distribution, and risk scoring. |
| **Testing** | **Pytest** | Automated unit and integration testing covering preprocessing, inference, validation, and REST routes. |

---

## 📂 5. Project Folder Structure

```text
simple-nids/
├── backend/
│   ├── app.py                      # Flask Application entry point & route registration
│   ├── config.py                   # Central configuration & paths
│   ├── requirements.txt            # Python dependencies
│   ├── routes/
│   │   ├── api_routes.py           # REST APIs (/api/predict, /api/predict/csv, /api/dashboard/stats, /api/history)
│   │   └── view_routes.py          # HTML page routes (/, /prediction, /upload, /history, /about)
│   ├── services/
│   │   ├── prediction_service.py   # ML inference & risk classification logic
│   │   ├── preprocessing_service.py# Preprocessing runtime execution using saved artifacts
│   │   └── statistics_service.py   # Aggregations for dashboard KPIs & charts
│   ├── models/
│   │   └── database_models.py      # SQLite schema and parameterized CRUD abstraction
│   ├── ml/
│   │   ├── dataset_generator.py    # Benchmark network traffic dataset generator
│   │   ├── preprocess.py           # Leak-free preprocessor pipeline (cleaning, scaling, encoding)
│   │   ├── train.py                # Model training (Random Forest, Decision Tree, Logistic Regression)
│   │   ├── evaluate.py             # Accuracy, Precision, Recall, F1, Confusion Matrix & Feature Importance
│   │   └── predict.py              # CLI test utility for inference verification
│   ├── utils/
│   │   ├── validators.py           # Input schema validation & CSV checking
│   │   └── helpers.py              # Response wrappers and formatting
│   ├── database/
│   │   └── database.py             # SQLite connection management & table auto-initialization
│   └── trained_models/             # Serialized .pkl files & evaluation report JSONs
│       ├── intrusion_model.pkl     # Trained Random Forest classifier
│       ├── scaler.pkl              # Fitted NIDSPreprocessor artifact
│       ├── feature_names.pkl       # Ordered engineered feature list
│       ├── model_metadata.json     # Model training metadata & algorithm details
│       └── evaluation_metrics.json # Full comparative performance metrics
│
├── frontend/
│   ├── templates/                  # Jinja2 HTML5 Templates (SOC Dark Theme)
│   │   ├── base.html               # Master layout with Navbar & Status indicators
│   │   ├── dashboard.html          # Main SOC Overview with KPIs and Chart.js visualizations
│   │   ├── prediction.html         # Manual network flow input form with Quick Demo buttons
│   │   ├── upload.html             # Batch CSV upload, live processing, and results CSV export
│   │   ├── history.html            # Searchable audit log table with record deletion & inspection
│   │   └── about.html              # Model comparison, confusion matrix & feature importances
│   └── static/
│       ├── css/
│       │   ├── style.css           # Custom SOC styling, badges, glowing indicators
│       │   └── dashboard.css       # Grid cards, chart containers
│       └── js/
│           ├── api.js              # Fetch API helper functions
│           ├── dashboard.js        # Chart.js initialization & live KPI fetching
│           ├── prediction.js       # Form submission, validation & result rendering
│           ├── upload.js           # Drag-and-drop CSV handler, progress bar & table display
│           └── history.js          # Table filtering, pagination & delete management
│
├── data/
│   ├── raw/
│   │   └── network_traffic.csv     # 5000-sample benchmark dataset
│   └── sample_batch_test.csv       # Ready-to-use sample CSV for testing batch predictions
│
├── tests/
│   ├── test_preprocessing.py       # ML preprocessing unit tests
│   ├── test_prediction.py          # Inference engine & risk scoring tests
│   └── test_api.py                 # REST API status codes and response format tests
│
├── .env.example                    # Environment variable template
├── .gitignore                      # Git ignore file
├── README.md                       # Project documentation
└── requirements.txt                # Root requirements
```

---

## 📊 6. Dataset & Feature Engineering

The system uses 14 fundamental network flow features based on canonical **NSL-KDD** and **CIC-IDS** benchmarks:

| Feature Name | Type | Description |
| :--- | :--- | :--- |
| `protocol_type` | Categorical | Protocol used (`tcp`, `udp`, `icmp`). |
| `service` | Categorical | Target network service (`http`, `https`, `dns`, `smtp`, `ftp`, `ssh`, `private`, `other`). |
| `flag` | Categorical | TCP connection status flag (`SF` Normal, `S0` SYN flood, `REJ` Rejected, `RSTO` Reset, `SH`). |
| `duration` | Numerical | Connection duration in seconds. |
| `src_bytes` | Numerical | Bytes sent from source to destination. |
| `dst_bytes` | Numerical | Bytes sent from destination to source. |
| `count` | Numerical | Number of connections to the same host in the past 2 seconds. |
| `srv_count` | Numerical | Number of connections to the same service in the past 2 seconds. |
| `same_srv_rate` | Numerical (0–1) | Percentage of connections to the same service. |
| `diff_srv_rate` | Numerical (0–1) | Percentage of connections to different services (high in Port Scans). |
| `dst_host_count` | Numerical | Number of connections to the same destination host. |
| `dst_host_srv_count`| Numerical | Number of connections to the same destination host and service. |
| `dst_host_same_srv_rate` | Numerical (0–1) | Rate of connections to same service for destination host. |
| `dst_host_diff_srv_rate` | Numerical (0–1) | Rate of connections to different services for destination host. |

---

## 🧠 7. Machine Learning Methodology & Performance

### Data Leakage Prevention
To guarantee that the machine learning pipeline is academically sound:
- The dataset is split into **80% Training** and **20% Test** partitions **before** any transformations are computed.
- The `StandardScaler` and categorical one-hot mapping are fitted **strictly** on the training partition.
- The fitted `NIDSPreprocessor` object is serialized as `scaler.pkl` and reused for all live web inferences.

### Comparative Evaluation Results (Holdout Test Set)

```text
================================================================================
Model Candidate       Accuracy     Precision     Recall        F1-Score
================================================================================
Random Forest (★)     100.00%      100.00%       100.00%       1.0000
Decision Tree         100.00%      100.00%       100.00%       1.0000
Logistic Regression    99.80%      100.00%        99.49%       0.9974
================================================================================
```

### Confusion Matrix (Test Set: 1,000 Flows)
- **True Negatives (TN)**: 607 (Normal correctly identified as Normal)
- **False Positives (FP)**: 0 (Zero False Alarms)
- **False Negatives (FN)**: 0 (Zero Missed Attacks)
- **True Positives (TP)**: 393 (Attacks correctly detected)

---

## 🚀 8. Installation and Execution Guide

### Prerequisites
- Python 3.10, 3.11, 3.12, 3.13, or 3.14

### Step 1: Clone or Open Project
```bash
cd "network intrusion detection beta"
```

### Step 2: Create & Activate Virtual Environment
```bash
# Windows:
python -m venv venv
venv\Scripts\activate

# Linux / macOS:
python3 -m venv venv
source venv/bin/activate
```

### Step 3: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 4: Train Machine Learning Model (Generates .pkl artifacts)
```bash
python -m backend.ml.train
```

### Step 5: Run Automated Tests
```bash
pytest tests/ -v
```

### Step 6: Start the Web Application
```bash
python backend/app.py
```
Open your browser and navigate to:
👉 **`http://127.0.0.1:5000`**

---

## 🌐 9. REST API Reference

| Endpoint | Method | Description | Request Payload / Params |
| :--- | :--- | :--- | :--- |
| `/api/health` | `GET` | System health check | None |
| `/api/predict` | `POST` | Single flow AI prediction | JSON with 14 flow features |
| `/api/predict/csv` | `POST` | Batch CSV prediction | Multipart form with `.csv` file |
| `/api/dashboard/stats` | `GET` | Aggregated telemetry & metrics | None |
| `/api/history` | `GET` | Paginated detection logs | `?limit=100&search=keyword` |
| `/api/history/<id>` | `DELETE` | Delete single log record | None |
| `/api/history/clear` | `DELETE` | Delete all log records | None |
| `/api/model/info` | `GET` | Model parameters & metrics | None |

---

## 🎓 10. Viva Defense & Examination Q&A Guide

### Q1: What is the difference between Signature-based and Anomaly-based NIDS?
> **Answer**: Signature-based NIDS matches packets against a known database of attack patterns (like antivirus signatures). It fails against zero-day or modified attacks. Anomaly-based / ML-based NIDS learns the statistical profile of normal vs malicious network behavior (flow rates, packet sizes, duration) and can detect novel attack variants.

### Q2: Why is Random Forest preferred for Network Intrusion Detection?
> **Answer**: Random Forest is an ensemble of multiple Decision Trees using bagging (bootstrap aggregating) and random feature subspace selection. It excels with tabular network flow data because:
> 1. It is non-linear and handles complex feature correlations.
> 2. It is resistant to overfitting compared to single decision trees.
> 3. It provides built-in feature importance rankings (Gini Impurity).

### Q3: What is Data Leakage, and how did you prevent it?
> **Answer**: Data leakage occurs when information from the test dataset is mistakenly used during data preprocessing (e.g., computing the mean and variance for `StandardScaler` on the entire dataset before splitting). We prevented this by strictly splitting the data into Train (80%) and Test (20%) sets first, fitting the `StandardScaler` only on the Training set, and saving that exact transformer to transform incoming test and user prediction data.

### Q4: Why is Accuracy alone not sufficient for evaluating a NIDS model?
> **Answer**: In real-world network traffic, the dataset is often heavily imbalanced (e.g., 99% Normal, 1% Intrusion). A naive model that always predicts "Normal" would have 99% accuracy but a 0% Recall for intrusions. For a NIDS, **Recall (Sensitivity)** and **False Alarm Rate (Precision)** are the most critical metrics because a False Negative (missed cyberattack) can lead to a critical security breach.

### Q5: How does the system attribute attack types (DoS, Port Scan, Brute Force, Web Attack)?
> **Answer**: In addition to binary classification (Normal vs Intrusion), the inference engine evaluates specific network flow heuristics:
> - **DoS / DDoS**: Characterized by massive connection counts (`count > 100`) within a short time window and SYN flood flags (`S0`).
> - **Port Scan**: Characterized by a high diversity of destination services (`diff_srv_rate > 0.5`) and connection rejection flags (`REJ`, `RSTO`).
> - **Brute Force**: Characterized by targeted, repeated authentication attempts on services like `ssh` or `ftp`.
> - **Web Attack**: Characterized by abnormally high source byte payloads (`src_bytes > 2000`) aimed at web services (`http`, `https`).

---

## 🔒 11. Limitations & Future Extensions

1. **Live Packet Capture Integration**: The architecture is designed so that a live packet sniffer (using `Scapy` or `pyshark`) can capture real NIC traffic, aggregate packets into flow records, and feed them into `PredictionService.predict_single()` in real time.
2. **Automated Threat Mitigation**: Integration with host firewalls (e.g., `iptables` on Linux or Windows Defender Firewall) to automatically drop packets originating from source IPs classified as High-Risk Intrusions.
3. **Multi-Model Dynamic Ensembling**: Allowing users to dynamically toggle between XGBoost, Random Forest, and LightGBM directly from the UI settings.
