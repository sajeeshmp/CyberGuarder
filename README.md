# CyberGuarder

### Detect. Analyse. Protect.

CyberGuarder is an intelligent cybersecurity and digital
threat awareness web application combining explainable
security rules, machine learning and threat intelligence
to identify potential phishing threats.

## Features

- Message phishing detection
- Advanced URL structure analysis
- OpenPhish threat intelligence
- Machine learning email classification
- Explainable risk scoring
- Security recommendations
- Interactive security analytics
- Downloadable PDF reports
- Session-based scan history
- Optional local SQLite history
- Administrator authentication
- Opt-in anonymous platform analytics
- Website maintenance controls
- Obsidian Prism glassmorphism interface

## Technology Stack

| Category | Technology |
|---|---|
| Programming Language | Python |
| Web Framework | Streamlit |
| Machine Learning | Scikit-learn |
| Data Processing | Pandas, NumPy |
| Visualization | Plotly |
| Database | SQLite |
| PDF Generation | ReportLab |
| Model Serialization | Joblib |
| Threat Intelligence | OpenPhish |

## System Architecture

```mermaid
flowchart TD
    A[User Input] --> B[Message and URL Analysis]
    B --> C[Rule-Based Detection]
    B --> D[Threat Intelligence]
    B --> E[Experimental Email ML]
    C --> F[Rule-Based Risk Score]
    D --> F
    E --> G[Analysis Results]
    F --> G
    G --> H[Private Session History]
    G --> I[PDF Report]
    G --> J[Opt-in Aggregate Analytics]
    J --> K[Admin Database]
    K --> L[Administrator Dashboard]
```

## Machine Learning Performance

Algorithm: Logistic Regression with TF-IDF vectorization.

| Metric | Result |
|---|---:|
| Original dataset size | 18,650 |
| Cleaned records | 17,504 |
| Training samples | 14,003 |
| Testing samples | 3,501 |
| Accuracy | 97.94% |
| Precision | 96.88% |
| Recall | 97.62% |
| F1 Score | 97.25% |

These results were obtained from a held-out email dataset.
They do not guarantee equivalent real-world performance.

A separate evaluation of 15 synthetic legitimate messages
produced a 60% false-positive rate.

Consequently, machine learning predictions remain experimental
and are limited to email analysis. They are presented separately
from the rule-based risk score.

## Installation

Recommended Python version: 3.12

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

## Machine Learning Model

Dataset source:

https://huggingface.co/datasets/zefang-liu/phishing-email-dataset

Review the dataset's usage terms before downloading or
redistributing it.

Place the dataset at:

```text
sample_data/Phishing_Email.csv
```

Train the model:

```powershell
python train_ml_model.py
```

The generated model is saved at:

```text
models/phishing_model.joblib
```

The dataset and generated model are intentionally excluded
from the public repository.

Only load trusted model files.

## Running CyberGuarder

```powershell
python -m streamlit run app.py
```

Open:

http://localhost:8501

## Administrator Portal

Configure an administrator password:

```powershell
python configure_admin.py
```

Enable the local administrator portal:

```powershell
$env:CYBERGUARD_ENABLE_ADMIN="1"
python -m streamlit run app.py --server.address 127.0.0.1
```

Navigate to:

About > Administrator Portal

Administrator features include:

- Opt-in aggregate scan statistics
- Flagged scan counts
- High-risk scan counts
- Maintenance mode
- Password authentication
- Session expiry and logout

The administrator portal is a local prototype and should
not be exposed publicly without additional security controls.

## Privacy

CyberGuarder does not visit submitted suspicious URLs.

Scan history is session-based by default.

An optional local SQLite history mode is available for
single-user environments.

Anonymous administrative analytics are collected only
when users opt in.

The administrator analytics database does not store
original user messages or submitted URLs.

Passwords, databases, datasets and local secrets are
excluded from version control.

## Project Structure

```text
CyberGuard/
|-- app.py
|-- configure_admin.py
|-- train_ml_model.py
|-- evaluate_ml_model.py
|-- requirements.txt
|-- README.md
|-- assets/
|-- components/
|-- core/
|-- database/
|-- tests/
|-- models/          # Generated locally
|-- sample_data/     # Downloaded separately
`-- .streamlit/
```

## Automated Testing

```powershell
python -m unittest discover -s tests -v
```

The saved-model integration test requires a trained model.

## Limitations

- Detection results are preliminary assessments.
- A low risk score does not prove that content is safe.
- Machine learning may produce incorrect predictions.
- Threat-feed availability depends on the external provider.
- The current admin system is not production-ready.
- Permanent registered user accounts are not implemented.

## Project Purpose

Developed as an educational CSE Data Science engineering
project focused on cybersecurity, machine learning,
explainable detection and digital threat awareness.

## Disclaimer

CyberGuarder is an educational security assessment tool,
not a replacement for professional cybersecurity services.
## Detection Reliability Improvements

CyberGuarder includes several explainable detection safeguards:

- Context-aware handling of specific security awareness messages.
- Low-severity warnings for unencrypted HTTP connections.
- Increased risk scoring when urgency and sensitive information
  requests occur together.
- Experimental ML classification restricted to emails
  containing more than 30 words.

### Model Evaluation

| Evaluation | Original Model | Candidate Model |
|---|---:|---:|
| Held-out dataset accuracy | 97.94% | 98.06% |
| Short dataset email accuracy | 94.55% | 95.72% |
| Synthetic diagnostic accuracy | 65.00% | 65.00% |
| Synthetic false positive rate | 70.00% | 70.00% |

The original trained model remains active.

The candidate model showed modest improvements on the original
dataset but did not improve the small synthetic benchmark.

ML classification is withheld for short emails as a conservative
prototype safeguard. Rule-based and URL detection remain active.

The risk score is a heuristic assessment, not a calibrated
probability of phishing.

Further representative training data and independent evaluation
are needed before production use.