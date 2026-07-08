# Paper / code alignment notes

Verified aligned (code reproduces the paper exactly):
- Feature extraction: src/lexical/features.py = the 16 descriptors of Table 2.
- Split protocol: stratified 80/20, random_state=42 (train 862,008 / test 215,503).
- Random Forest: n_estimators=100, random_state=42 -> accuracy 0.9532674719145441 (= Table 5, S1.1).
- Ten-model benchmark: evaluation/evaluate_models.py (= Table 4, Supplementary S1).
- Decision thresholds: Risk < 30 SAFE, 30-69 SUSPICIOUS, >= 70 MALICIOUS (src/pipeline/hybrid_detector.py).

RESOLVED (paper v9): Sect. 3.5, Eq. (1), Table 3 and Fig. 4 of the paper now
describe the implemented scheme exactly: bounded additive evidence contributions
(src/config/constants.py), clipped to [0, 100], with the whitelist as a negative
contribution and thresholds 30/70 for the three-level decision.
