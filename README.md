# HybridShield AI — Multi-Layer Phishing URL Detection Platform

**Hybrid machine learning + multi-criteria risk scoring for explainable detection of phishing URLs.**

HybridShield AI analyses a URL along eight independent dimensions — lexical machine learning, DNS, WHOIS/RDAP, SSL/TLS, HTML content, automated browser behaviour, OCR of the rendered page, and VirusTotal reputation — running them in parallel and fusing their evidence into an interpretable **Risk Score (0–100)** mapped to a three-level decision: **SAFE / SUSPICIOUS / MALICIOUS**. Every verdict comes with the complete per-module evidence chain, a persistent scan history (SQLite), and an automatically generated PDF report.

> This repository is the official implementation of the paper
> *"HybridShield AI: A Hybrid Machine Learning and Multi-Criteria Risk-Scoring Framework for Explainable Detection of Phishing URLs"* (under submission).
> Running the scripts below reproduces the paper's results exactly.

---

## Results (reproducible)

Lexical module benchmark: ten classifiers, one fixed stratified 80/20 split of the
1,077,511-URL corpus (`random_state=42`), sixteen lexical features (Table 2 of the paper).
Held-out test set: 215,503 URLs (159,498 legitimate / 56,005 phishing), never seen during training.

| Model | Accuracy | Phishing P | Phishing R | Phishing F1 | Macro F1 |
|---|---|---|---|---|---|
| **Random Forest (selected)** | **0.9533** | **0.939** | **0.877** | **0.907** | **0.938** |
| Extra Trees | 0.9525 | 0.941 | 0.872 | 0.905 | 0.937 |
| Bagging | 0.9517 | 0.942 | 0.868 | 0.903 | 0.935 |
| k-Nearest Neighbors | 0.9503 | 0.940 | 0.864 | 0.900 | 0.934 |
| Decision Tree | 0.9446 | 0.920 | 0.861 | 0.890 | 0.926 |
| Gradient Boosting (hist.) | 0.9362 | 0.920 | 0.826 | 0.871 | 0.914 |
| Linear SVC | 0.9130 | 0.917 | 0.731 | 0.814 | 0.878 |
| Logistic Regression | 0.9127 | 0.913 | 0.734 | 0.814 | 0.878 |
| AdaBoost | 0.8196 | 0.649 | 0.667 | 0.658 | 0.768 |
| Gaussian Naive Bayes | 0.7841 | 0.694 | 0.303 | 0.422 | 0.645 |

Full verbatim classification reports: [`evaluation/Supplementary_S1_Classification_Reports.txt`](evaluation/Supplementary_S1_Classification_Reports.txt).

## Dataset

`data/dataset_repaired.csv` — 1,077,511 labelled URLs (797,486 legitimate, 280,025 malicious),
obtained from the public [Kaggle collection](https://www.kaggle.com/datasets/harisudhan411/phishing-and-legitimate-urls).
Malicious URLs originate from the [PhishTank](https://www.phishtank.com/),
[URLhaus](https://urlhaus.abuse.ch/) and [OpenPhish](https://openphish.com/) feeds;
legitimate URLs come from the Alexa and [Tranco](https://tranco-list.eu/) top-site rankings.
The file is the *repaired* version of the corpus: an earlier preprocessing step had corrupted
30% of the URL strings by replacing the digits `0`/`1` with the label words; the repair
restores the original strings (labels unchanged).

> **Full installation and usage guide:** see [USAGE.md](USAGE.md).

## Quick start

```bash
git clone https://github.com/zaouimed00-oss/HybridShield-AI.git
cd HybridShield-AI
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
playwright install chromium                             # headless browser module

# External requirements
#  - Tesseract OCR: https://tesseract-ocr.github.io/tessdoc/Installation.html
#  - VirusTotal API key (free): copy .env.example to .env and fill VT_API_KEY

# The trained model ships with the repository (models/lexical_model.pkl).
# To retrain it from scratch (~5 min; reproduces Table 5 / S1.1 of the paper):
python -m src.lexical.train_lexical

# 2) Launch the platform
streamlit run app.py
```

## Reproducing the paper

| Paper artifact | Command |
|---|---|
| Table 5, Fig. 6 (Random Forest report) | `python -m src.lexical.train_lexical` |
| Table 4, Supplementary S1 (10-model benchmark) | `python -m evaluation.evaluate_models` |

Both scripts use the same fixed split (`test_size=0.20, stratify=y, random_state=42`) and the
same feature extractor (`src/lexical/features.py`), so the printed reports match the paper
to the last digit (e.g. Random Forest accuracy `0.9532674719145441`).

## Repository structure

```
├── app.py                     # Streamlit entry point (scanner UI)
├── dashboard.py               # Statistics dashboard
├── data/
│   └── dataset_repaired.csv   # 1,077,511 labelled URLs (see Dataset section)
├── evaluation/                # Official experiments of the paper
│   ├── evaluate_models.py     #   10-model benchmark (Table 4 / Supplementary S1)
│   ├── results.json           #   Machine-readable metrics
│   └── Supplementary_S1_...   #   Verbatim classification reports
├── models/                    # Trained model (included; regenerate with train_lexical)
├── src/
│   ├── lexical/               # 16-feature extractor, training, prediction, whitelist
│   ├── behavioral/            # DNS, WHOIS/RDAP, SSL/TLS, HTML, browser, OCR, VirusTotal
│   ├── pipeline/              # Parallel hybrid detector + risk-scoring engine
│   ├── reports/               # PDF report generation
│   ├── database/              # SQLite persistence
│   ├── config/                # Weights, thresholds, keyword lists
│   └── utils/                 # URL normalization, logging
└── reports/                   # Scan artifacts (generated at runtime, git-ignored)
```

## Configuration

| Variable | Purpose |
|---|---|
| `VT_API_KEY` | VirusTotal API key (the reputation module is skipped gracefully if unset) |

## Authors

- **Mustapha Hafidi** — Higher School of Technology of Guelmim (ESTG), Ibn Zohr University, Morocco
- **Mohamed Zaoui** — Laboratory LIMATI, FPBM, Sultan Moulay Slimane University, Beni Mellal, Morocco
- **Yassine Sadqi** — Laboratory of Computer and Systems Engineering (L2IS), Faculty of Sciences and Techniques, Cadi Ayyad University, Marrakesh, Morocco

## Citation

If you use this platform or dataset, please cite:

```bibtex
@article{zaoui2026hybridshield,
  title   = {HybridShield AI: A Hybrid Machine Learning and Multi-Criteria
             Risk-Scoring Framework for Explainable Detection of Phishing URLs},
  author  = {Zaoui, Mohamed and Hafidi, Mustapha and sadqi, Yassine},
  year    = {2026},
  note    = {Under submission}
}
```

## License

MIT — see [LICENSE](LICENSE).
