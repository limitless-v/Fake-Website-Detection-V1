# Reinforcement Learning Migration — Full Implementation Plan

## Project

**Fake-Website-Detection-V1**

Repository:

https://github.com/limitless-v/Fake-Website-Detection-V1

## Objective

Replace the current Random Forest-centered phishing detection pipeline with a reinforcement-learning-based decision system while preserving the existing API and Chrome extension compatibility during migration.

The recommended architecture is **not** to blindly replace `RandomForestClassifier` with an RL algorithm. The existing supervised phishing features remain useful as the observation/state representation, while an RL agent learns the security decision policy:

```text
URL
 ↓
Feature Extraction
 ↓
Risk / State Construction
 ↓
RL Agent
 ↓
Allow / Warn / Block / Gather Evidence
 ↓
User / Browser
 ↓
Validated Feedback
 ↓
Offline Retraining
```

The initial implementation should use **PPO (Proximal Policy Optimization)** with Gymnasium and Stable-Baselines3.

---

# 1. Current System Analysis

## 1.1 Current model

The repository currently trains a `RandomForestClassifier` in `model.py`.

The training pipeline:

1. Loads `dataset_phishing.csv`.
2. Removes `url` and `status` from the feature matrix.
3. Converts:
   - `phishing` → `1`
   - everything else → `0`
4. Performs an 80/20 train/test split.
5. Trains:

```python
RandomForestClassifier(
    n_estimators=100,
    random_state=42
)
```

6. Saves:

```text
models/phishing_model.pkl
models/feature_names.pkl
```

7. `predict_url()` extracts features, loads the saved model, predicts the class, and returns class probabilities.

## 1.2 Current feature extraction

`model.py` currently extracts URL and website features including:

- URL length
- hostname length
- IP-address usage
- dots
- hyphens
- `@`
- query parameters
- ampersands
- equal signs
- underscores
- percent encoding
- slashes
- colons
- commas
- semicolons
- dollar signs
- spaces
- `www`
- `.com`
- double slashes
- HTTP in path
- HTTPS token
- digit ratios
- subdomain count
- prefix/suffix usage
- URL-shortening services
- word statistics
- hyperlinks
- iframe
- popup JavaScript
- empty title
- login form

Many additional dataset features currently default to `0` if they are not dynamically extracted.

## 1.3 Current Flask API

`backend/app.py`:

```text
POST /predict
GET  /check
```

The backend:

1. Receives a URL.
2. Checks SSL.
3. Checks a hard-coded trusted-domain list.
4. Extracts features.
5. Runs Random Forest.
6. Adjusts probabilities based on SSL validity.
7. Returns:
   - prediction
   - safe
   - SSL status
   - confidence
   - message

## 1.4 Current browser extension

The extension sends:

```http
POST http://127.0.0.1:5001/predict
```

and displays a notification based on:

```text
Phishing
Safe
confidence
```

The first RL release must preserve this response contract as much as possible.

---

# 2. Target Architecture

## 2.1 High-level architecture

```text
                         ┌─────────────────┐
                         │ Chrome Extension│
                         └────────┬────────┘
                                  │
                                  │ URL
                                  ▼
                         ┌─────────────────┐
                         │   Flask API     │
                         └────────┬────────┘
                                  │
                                  ▼
                         ┌─────────────────┐
                         │ Feature Extractor│
                         └────────┬────────┘
                                  │
                                  ▼
                         ┌─────────────────┐
                         │ State Builder   │
                         └────────┬────────┘
                                  │
                                  ▼
                     ┌────────────────────────┐
                     │    PPO RL Agent        │
                     │                        │
                     │ Allow                  │
                     │ Warn                   │
                     │ Block                  │
                     │ Gather Evidence        │
                     └───────────┬────────────┘
                                 │
                                 ▼
                         ┌─────────────────┐
                         │ Decision Engine  │
                         └────────┬────────┘
                                  │
                                  ▼
                    ┌─────────────────────────┐
                    │ API Response / Extension│
                    └────────────┬────────────┘
                                 │
                                 ▼
                         ┌─────────────────┐
                         │ Feedback Store  │
                         └────────┬────────┘
                                  │
                                  ▼
                         ┌─────────────────┐
                         │ Offline Trainer │
                         └────────┬────────┘
                                  │
                                  ▼
                         ┌─────────────────┐
                         │ Model Evaluation│
                         └────────┬────────┘
                                  │
                                  ▼
                         ┌─────────────────┐
                         │ Model Registry  │
                         └─────────────────┘
```

---

# 3. Design Principles

## 3.1 Do not delete Random Forest immediately

The Random Forest implementation is the baseline.

It must remain available until:

- RL training is complete.
- RL evaluation is complete.
- RL beats or appropriately trades off against the baseline.
- API integration is validated.
- A rollback path exists.

## 3.2 RL should make decisions, not fabricate labels

The RL agent should learn:

```text
What should the system do?
```

rather than merely:

```text
Is this phishing?
```

Actions should represent security decisions.

## 3.3 Security errors have asymmetric costs

A false negative is generally more dangerous than a false positive.

Therefore:

```text
Allow phishing
```

must have a significantly larger negative reward than:

```text
Block legitimate
```

## 3.4 Production learning must be offline

Never modify the production policy directly from a single browser user's feedback.

Use:

```text
Prediction
 ↓
Feedback
 ↓
Validation
 ↓
Dataset
 ↓
Offline training
 ↓
Evaluation
 ↓
Approval
 ↓
Deployment
```

This reduces model-poisoning risk.

---

# 4. Repository Refactor

Create the following structure:

```text
Fake-Website-Detection-V1/
│
├── backend/
│   └── app.py
│
├── data/
│   └── dataset_phishing.csv
│
├── features/
│   ├── __init__.py
│   ├── extractor.py
│   └── state_builder.py
│
├── environment/
│   ├── __init__.py
│   └── phishing_env.py
│
├── models/
│   ├── feature_names.pkl
│   ├── scaler.pkl
│   ├── rl_agent.zip
│   └── metadata.json
│
├── training/
│   ├── __init__.py
│   ├── train_baseline.py
│   └── train_rl.py
│
├── evaluation/
│   ├── __init__.py
│   └── evaluate.py
│
├── inference/
│   ├── __init__.py
│   └── predictor.py
│
├── feedback/
│   ├── __init__.py
│   └── store.py
│
├── tests/
│   ├── test_features.py
│   ├── test_environment.py
│   ├── test_agent.py
│   ├── test_predictor.py
│   └── test_api.py
│
├── extension/
│   ├── background.js
│   ├── content.js
│   ├── popup.html
│   ├── popup.js
│   ├── manifest.json
│   └── icon.png
│
├── dataset_phishing.csv
├── model.py
├── requirements.txt
└── README.md
```

During migration, `model.py` can remain as a compatibility entry point, but new code should use the separated modules.

---

# 5. Dependencies

Add:

```text
gymnasium
stable-baselines3
torch
scikit-learn
pandas
numpy
requests
beautifulsoup4
flask
flask-cors
```

Optional development dependencies:

```text
pytest
pytest-cov
```

Do not add dependencies that are not required.

---

# 6. Feature Extraction Refactor

Move `extract_features()` from `model.py` to:

```text
features/extractor.py
```

The function should expose:

```python
def extract_features(url: str) -> dict:
    ...
```

It must:

1. Validate the URL.
2. Parse the URL safely.
3. Extract URL-level features.
4. Perform website-content extraction where appropriate.
5. Handle request failures without crashing.
6. Return every expected feature.
7. Never depend on model code.

---

# 7. Feature Validation

Add:

```python
def validate_features(features: dict, feature_names: list[str]) -> dict:
    ...
```

Responsibilities:

- Ensure every expected feature exists.
- Fill missing values deterministically.
- Reject unexpected non-numeric values.
- Prevent NaN and infinity.
- Maintain feature ordering.

Validation rules:

```text
Missing numeric feature → 0
NaN → 0
Infinity → 0
Non-numeric value → conversion/error handling
```

The feature vector must always have the same dimensionality.

---

# 8. State Builder

Create:

```text
features/state_builder.py
```

The state builder converts raw features and external evidence into the observation used by the RL environment.

Example:

```python
def build_state(
    features: dict,
    ssl_result: dict,
    reputation_result: dict | None = None
) -> np.ndarray:
    ...
```

The state should contain:

### URL signals

- URL length
- hostname length
- path length
- query length
- digit ratio
- special-character counts
- IP usage
- subdomain count
- shortening service
- suspicious token indicators

### Domain signals

- hostname structure
- prefix/suffix
- domain age where available
- DNS record availability
- suspicious TLD
- domain reputation

### Content signals

- hyperlinks
- iframe
- popup
- login form
- empty title
- external resources
- suspicious redirects

### Transport/security signals

- HTTPS
- SSL validity
- SSL errors
- certificate information

### Aggregated risk signals

Create derived values:

```text
url_risk
domain_risk
content_risk
ssl_risk
reputation_risk
```

These are useful for the agent and easier to interpret.

---

# 9. State Normalization

RL training should use normalized observations.

Use:

```text
sklearn.preprocessing.StandardScaler
```

or an equivalent deterministic scaler.

Training:

```text
raw state
 ↓
fit scaler on training data only
 ↓
normalized state
 ↓
PPO
```

Save:

```text
models/scaler.pkl
```

Never fit the scaler on the test set.

Never refit the production scaler during inference.

---

# 10. RL Environment

Create:

```text
environment/phishing_env.py
```

Class:

```python
class PhishingDetectionEnv(gym.Env):
    ...
```

The environment should follow Gymnasium's API:

```python
reset()
step(action)
```

---

# 11. Environment Observation Space

The observation is the normalized feature/state vector.

Example:

```python
self.observation_space = gym.spaces.Box(
    low=-np.inf,
    high=np.inf,
    shape=(NUM_FEATURES,),
    dtype=np.float32
)
```

The exact shape must be calculated dynamically from the feature configuration.

Do not hard-code the number unless the feature schema is frozen.

---

# 12. Action Space

Initial action space:

```text
0 = ALLOW
1 = WARN
2 = BLOCK
3 = GATHER_EVIDENCE
```

Implementation:

```python
self.action_space = gym.spaces.Discrete(4)
```

---

# 13. Action Semantics

## 13.1 ALLOW

The agent believes the website is sufficiently safe.

Final action.

## 13.2 WARN

The agent believes the website is suspicious but does not have enough evidence to justify blocking.

Final action.

## 13.3 BLOCK

The agent believes the website presents a significant phishing risk.

Final action.

## 13.4 GATHER_EVIDENCE

The agent requests another available security signal.

Examples:

```text
SSL validation
Domain reputation
DNS information
Redirect analysis
Additional HTML analysis
```

The evidence-gathering action should not be allowed indefinitely.

Set:

```text
max_evidence_steps = 2 or 3
```

After the limit, the environment must force a final decision.

---

# 14. Episode Design

A single website should represent one episode.

Simple initial episode:

```text
reset()
 ↓
website state
 ↓
agent action
 ↓
reward
 ↓
done
```

For evidence gathering:

```text
reset()
 ↓
initial state
 ↓
GATHER_EVIDENCE
 ↓
new evidence
 ↓
updated state
 ↓
agent action
 ↓
final decision
 ↓
done
```

---

# 15. Ground Truth

The dataset label is the training ground truth.

Mapping:

```text
phishing   → 1
legitimate → 0
```

Do not expose the ground-truth label to the agent observation.

The environment may use the label internally to calculate the reward.

---

# 16. Reward Function

Initial reward design:

| Actual | Action | Reward |
|---|---|---:|
| Legitimate | Allow | +5 |
| Phishing | Block | +10 |
| Phishing | Warn | +6 |
| Legitimate | Warn | -1 |
| Legitimate | Block | -10 |
| Phishing | Allow | -20 |
| Any | Useful evidence request | +1 |
| Any | Unnecessary evidence request | -1 |

The exact values should be configurable.

Create:

```python
REWARD_CONFIG = {
    "correct_allow": 5,
    "correct_block": 10,
    "phishing_warn": 6,
    "legitimate_warn": -1,
    "false_positive_block": -10,
    "false_negative_allow": -20,
    "useful_evidence": 1,
    "unnecessary_evidence": -1,
}
```

Do not bury reward values throughout the environment.

---

# 17. Reward Tuning

The initial reward values are hypotheses, not final values.

Run experiments with multiple configurations.

Example:

```text
Reward configuration A
false negative = -20

Reward configuration B
false negative = -30

Reward configuration C
false negative = -50
```

Compare:

- phishing recall
- false negatives
- false positives
- average reward
- number of unnecessary blocks
- number of evidence requests

The security objective should be prioritized over raw accuracy.

---

# 18. PPO Agent

Create:

```text
training/train_rl.py
```

Use Stable-Baselines3:

```python
from stable_baselines3 import PPO
```

Initial configuration should be conservative.

Example:

```python
model = PPO(
    "MlpPolicy",
    env,
    verbose=1,
    seed=42,
)
```

Do not immediately optimize dozens of hyperparameters.

First establish a reproducible working baseline.

---

# 19. PPO Training Pipeline

Pipeline:

```text
dataset_phishing.csv
 ↓
clean dataset
 ↓
split train/validation/test
 ↓
feature processing
 ↓
fit scaler on train
 ↓
create Gymnasium environment
 ↓
train PPO
 ↓
save agent
 ↓
evaluate validation set
 ↓
final test evaluation
```

Save:

```text
models/rl_agent.zip
models/scaler.pkl
models/feature_names.pkl
models/metadata.json
```

---

# 20. Train / Validation / Test Split

Do not use a single train/test split for all decisions.

Use:

```text
70% training
15% validation
15% test
```

or another justified split.

The test set must remain untouched until final evaluation.

Use a fixed random seed.

Example:

```python
random_state = 42
```

---

# 21. Avoid Data Leakage

Ensure that:

- scaler is fit only on training data
- feature selection is performed before test evaluation
- test labels are not visible during training
- feedback data does not leak test examples
- duplicate URLs are handled
- near-duplicate domains are considered when creating splits

If the dataset contains the same or closely related domains in multiple splits, reported performance may be artificially high.

---

# 22. Baseline Evaluation

Create:

```text
evaluation/evaluate.py
```

Evaluate the existing Random Forest before RL.

Record:

```text
accuracy
precision
recall
f1
roc_auc
confusion matrix
false positive rate
false negative rate
```

Also calculate:

```text
average security cost
```

using the same reward/cost matrix.

---

# 23. RL Evaluation

Evaluate the RL agent using exactly the same held-out test set.

Convert final actions into binary classification:

```text
ALLOW → legitimate
WARN  → suspicious/phishing
BLOCK → phishing
```

For reporting, keep the original 3-way decision too.

Report:

```text
Allow
Warn
Block
```

separately.

---

# 24. Important Evaluation Rule

Do not compare:

```text
Random Forest accuracy
```

against:

```text
RL average reward
```

as if they are the same metric.

Use two evaluation layers.

### Classification layer

```text
Accuracy
Precision
Recall
F1
ROC-AUC
```

### Decision layer

```text
Average reward
False-negative cost
False-positive cost
Decision distribution
Evidence requests
```

---

# 25. Confusion Matrix

Generate:

```text
                 Predicted
               Legit   Phish
Actual Legit     TN      FP
Actual Phish     FN      TP
```

The main security metric should be:

```text
FN rate
```

because allowing a phishing website is a critical failure.

---

# 26. Model Metadata

Create:

```text
models/metadata.json
```

Example structure:

```json
{
  "model_type": "PPO",
  "algorithm": "PPO",
  "environment_version": "1.0.0",
  "feature_version": "1.0.0",
  "training_seed": 42,
  "training_dataset": "dataset_phishing.csv",
  "training_date": "...",
  "feature_count": 0,
  "reward_config": {},
  "validation_metrics": {},
  "test_metrics": {}
}
```

Populate values programmatically.

---

# 27. Inference Layer

Create:

```text
inference/predictor.py
```

The predictor should load:

```text
rl_agent.zip
scaler.pkl
feature_names.pkl
metadata.json
```

Only load them once when the Flask application starts.

Do not reload the model for every request.

---

# 28. Predictor API

Implement:

```python
class PhishingPredictor:

    def __init__(self, ...):
        ...

    def predict(self, url: str) -> dict:
        ...
```

Return a structured result:

```python
{
    "prediction": "Phishing",
    "safe": False,
    "action": "block",
    "confidence": 0.94,
    "risk_level": "high",
    "risk_factors": [...],
}
```

---

# 29. Confidence Handling

An RL policy does not naturally provide the same calibrated class probability as Random Forest.

Therefore do not blindly expose:

```text
confidence = PPO probability
```

as if it were calibrated classification confidence.

Instead distinguish:

```text
policy_score
decision_confidence
risk_score
```

If a user-facing percentage is required, create a separate calibration procedure on the validation set.

Example:

```text
risk_score = 0–1
confidence = calibrated 0–100
```

Document the difference.

---

# 30. Risk Levels

Map decisions to:

```text
LOW
MEDIUM
HIGH
CRITICAL
```

Example:

```text
ALLOW  → LOW
WARN   → MEDIUM
BLOCK  → HIGH / CRITICAL
```

The final mapping should be configurable.

---

# 31. Evidence Gathering

Create an evidence abstraction:

```python
class EvidenceProvider:
    def collect(self, url):
        ...
```

Potential providers:

```text
SSLProvider
DNSProvider
DomainReputationProvider
RedirectProvider
HTMLProvider
```

The initial version should use the evidence already available in the repository:

```text
SSL verification
URL features
HTML features
```

Additional providers can be added later.

---

# 32. SSL Integration

The current backend performs SSL validation.

Move it into:

```text
features/evidence.py
```

or:

```text
features/providers/ssl_provider.py
```

Return structured data:

```python
{
    "ssl_valid": True,
    "ssl_error": None,
    "issuer": ...,
    "subject": ...
}
```

Do not manually add `0.5` to phishing probability.

Instead feed SSL state into the RL observation.

---

# 33. Trusted Domain Handling

The current backend contains a hard-coded `TRUSTED_DOMAINS` list.

Do not use it as a separate unconditional prediction path in the final architecture.

Instead:

```text
trusted_domain
 ↓
state feature
 ↓
RL decision
```

If an allowlist is retained for safety, make it an explicit policy layer with:

- versioning
- audit logging
- tests
- documented precedence

Do not return `100%` confidence simply because a domain appears in a static list.

---

# 34. Flask API Migration

Keep:

```text
POST /predict
GET /check
```

for backward compatibility.

Replace:

```python
model.predict(...)
model.predict_proba(...)
```

with:

```python
predictor.predict(url)
```

---

# 35. Target `/predict` Response

Example:

```json
{
  "url": "https://example.com",
  "prediction": "Safe",
  "safe": true,
  "action": "allow",
  "risk_level": "low",
  "confidence": 92.4,
  "ssl_valid": true,
  "ssl_error": null,
  "risk_factors": [],
  "message": "This site appears safe."
}
```

Phishing example:

```json
{
  "url": "https://example.example/login",
  "prediction": "Phishing",
  "safe": false,
  "action": "block",
  "risk_level": "high",
  "confidence": 96.1,
  "ssl_valid": false,
  "ssl_error": "Site does not use HTTPS",
  "risk_factors": [
    "Suspicious URL structure",
    "Login form detected",
    "Invalid HTTPS/SSL state"
  ],
  "message": "This site appears to be a phishing attempt."
}
```

The exact confidence value must come from the implemented calibration method, not a fabricated number.

---

# 36. Browser Extension Compatibility

The extension currently expects:

```text
prediction
confidence
```

Keep these fields.

Add:

```text
action
risk_level
risk_factors
```

without breaking the existing UI.

The extension should initially behave as:

```text
prediction == Phishing
    → phishing notification

otherwise
    → safe/warning notification
```

Later, update the extension to distinguish:

```text
Allow
Warn
Block
```

---

# 37. Extension Migration

Update `background.js` to handle:

```javascript
switch (data.action) {
    case "block":
        // Strong phishing warning
        break;

    case "warn":
        // Suspicious website warning
        break;

    case "allow":
        // Safe result
        break;
}
```

Do not hard-code security decisions in JavaScript.

The backend remains the source of the ML decision.

---

# 38. Feedback API

Add:

```text
POST /feedback
```

Example:

```json
{
  "prediction_id": "uuid",
  "feedback": "incorrect"
}
```

Possible feedback values:

```text
correct
incorrect
unknown
```

Do not accept arbitrary labels from users as ground truth without validation.

---

# 39. Prediction IDs

Every prediction should receive a unique ID.

Example:

```text
prediction_id = UUID
```

Store it with:

```text
timestamp
URL hash
state hash
action
risk score
model version
```

Avoid storing raw URLs unnecessarily.

---

# 40. Feedback Storage

Initial implementation can use SQLite for development.

Schema:

```sql
CREATE TABLE prediction_feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    prediction_id TEXT NOT NULL,
    feedback TEXT NOT NULL,
    created_at TEXT NOT NULL,
    model_version TEXT,
    feature_version TEXT
);
```

For production, use a proper persistent database if required by deployment.

---

# 41. Privacy

Do not store full URLs by default if unnecessary.

URLs may contain:

```text
tokens
session IDs
email addresses
user IDs
query parameters
```

Prefer:

```text
URL hash
domain
sanitized path
```

where possible.

Provide a clear retention policy.

---

# 42. Feedback Validation

Feedback should not immediately become ground truth.

Validation hierarchy:

```text
High confidence verified source
        ↓
Security/reputation source
        ↓
Validated user feedback
        ↓
Unverified user feedback
```

Only trusted/validated labels should be used for high-confidence retraining.

---

# 43. Offline Retraining

Create:

```text
training/retrain.py
```

Pipeline:

```text
feedback store
 ↓
extract candidate examples
 ↓
validate labels
 ↓
deduplicate
 ↓
merge with original dataset
 ↓
create new training split
 ↓
train candidate PPO
 ↓
evaluate
 ↓
compare with production model
 ↓
approve/reject
```

---

# 44. Model Promotion

Never overwrite the production model immediately.

Use:

```text
models/
├── production/
│   └── rl_agent.zip
│
├── candidates/
│   └── rl_agent_candidate.zip
│
└── archive/
    ├── rl_agent_v1.zip
    └── rl_agent_v2.zip
```

Promotion:

```text
candidate
 ↓
evaluation
 ↓
approval
 ↓
production
```

---

# 45. Model Rollback

Every deployed model must have:

```text
model version
feature version
training dataset version
reward version
```

If a new model causes unacceptable false negatives:

```text
production model
      ↓
rollback previous version
```

Rollback must not require retraining.

---

# 46. Tests

## 46.1 Feature tests

Test:

- valid URL
- invalid URL
- IP URL
- HTTPS URL
- HTTP URL
- long URL
- query parameters
- special characters
- empty page
- missing HTML
- unreachable website

## 46.2 Environment tests

Test:

- reset
- action validation
- reward calculation
- episode termination
- evidence limit
- observation shape
- observation dtype
- action space

## 46.3 Predictor tests

Test:

- model loading
- scaler loading
- feature ordering
- valid prediction
- malformed URL
- model failure
- missing model

## 46.4 API tests

Test:

```text
POST /predict
GET /check
POST /feedback
```

Test:

- missing URL
- invalid JSON
- timeout
- internal model error
- valid response schema

---

# 47. Security Tests

Test against:

- malformed URLs
- extremely long URLs
- SSRF-like URLs
- localhost URLs
- private IP addresses
- loopback addresses
- invalid schemes
- redirects
- DNS failures
- SSL failures
- request timeouts

The URL fetcher must not become an SSRF vulnerability.

At minimum, explicitly consider blocking or restricting:

```text
127.0.0.0/8
10.0.0.0/8
172.16.0.0/12
192.168.0.0/16
169.254.0.0/16
::1
fc00::/7
```

for server-side fetching where appropriate.

---

# 48. Dataset Quality

Before RL training, inspect:

- class balance
- duplicate URLs
- duplicate domains
- missing values
- invalid values
- feature distributions
- label consistency
- train/test leakage

Generate a data-quality report.

Do not assume the CSV is clean simply because the Random Forest currently trains successfully.

---

# 49. Class Imbalance

If phishing and legitimate classes are imbalanced, do not automatically oversample without evaluation.

Possible approaches:

- balanced sampling
- reward weighting
- stratified splitting
- class-aware episode sampling

For RL, reward design may already account for the cost imbalance.

---

# 50. Random Forest Baseline Preservation

Keep:

```text
training/train_baseline.py
```

and optionally:

```text
models/random_forest_baseline.pkl
```

The baseline should be reproducible.

The final evaluation report should include:

```text
Random Forest
PPO
```

side by side.

---

# 51. Shadow Mode

Before replacing the production decision system, add shadow mode:

```text
URL
 ↓
RL prediction
 ↓
logged only

Random Forest
 ↓
actual user decision
```

This allows comparison on real traffic without allowing the experimental agent to block users.

Log:

```text
URL hash
RF decision
RL decision
model versions
risk scores
timestamp
```

---

# 52. Canary Deployment

After shadow mode:

```text
100% RF
 ↓
90% RF / 10% RL
 ↓
50% RF / 50% RL
 ↓
10% RF / 90% RL
 ↓
100% RL
```

Only proceed if security metrics remain within acceptable thresholds.

---

# 53. Monitoring

Track:

```text
requests/minute
prediction latency
feature extraction latency
SSL lookup latency
RL inference latency
errors
timeouts
allow rate
warn rate
block rate
feedback rate
false-positive reports
false-negative reports
```

Monitor model drift.

---

# 54. Model Drift

Watch for changes in:

- URL structure
- phishing techniques
- TLD distribution
- HTML behavior
- domain age
- redirect patterns
- feature distributions

A model trained on historical phishing examples may degrade as attacker behavior changes.

---

# 55. RL-Specific Monitoring

Track:

```text
average episode reward
action distribution
evidence-request frequency
block frequency
warn frequency
allow frequency
```

Danger signs:

```text
Agent blocks almost everything
Agent allows almost everything
Agent requests evidence excessively
Average reward suddenly decreases
False-negative rate rises
```

---

# 56. Explainability

For every decision, create a reason list from the observed state.

Example:

```text
Risk factors:
- IP address used instead of domain
- Unusually long URL
- Login form detected
- Suspicious hostname structure
- Invalid SSL
```

Do not claim that these factors are mathematically responsible for the decision unless the implementation provides a valid attribution method.

Label them as:

```text
Observed risk signals
```

rather than:

```text
The model definitely decided because of X
```

---

# 57. Error Handling

The system must never crash because a website:

- refuses connections
- times out
- returns invalid HTML
- has invalid SSL
- redirects
- contains malformed markup

Fallback strategy:

```text
Feature extraction failure
 ↓
partial state
 ↓
safe conservative decision
```

The fallback must be explicitly designed and tested.

Do not silently convert every failure into "safe."

---

# 58. Timeouts

Keep external requests bounded.

Recommended initial values:

```text
HTTP request: 3–5 seconds
SSL check: 5 seconds
DNS lookup: bounded
```

The API must not wait indefinitely for a website.

---

# 59. Concurrency

The Flask API may receive multiple requests.

Do not:

- train the model during an inference request
- mutate the PPO model during inference
- reload model files for every request

Inference should be read-only.

---

# 60. Reproducibility

Every training run should record:

```text
Python version
dependency versions
dataset hash
feature version
random seed
reward configuration
PPO configuration
training steps
training date
```

This should be saved into:

```text
models/metadata.json
```

---

# 61. Initial PPO Configuration

Start with a simple configuration.

Example:

```python
PPO(
    "MlpPolicy",
    env,
    learning_rate=3e-4,
    n_steps=2048,
    batch_size=64,
    n_epochs=10,
    gamma=0.99,
    gae_lambda=0.95,
    clip_range=0.2,
    ent_coef=0.01,
    verbose=1,
    seed=42,
)
```

These are starting values, not guaranteed optimal values.

Tune only after the environment and reward system are validated.

---

# 62. Training Reproducibility

Set:

```python
SEED = 42
```

Apply the seed consistently to:

- NumPy
- Python random
- Gymnasium
- PPO

where supported.

---

# 63. Training Commands

Add commands such as:

```bash
python training/train_baseline.py
```

```bash
python training/train_rl.py
```

```bash
python evaluation/evaluate.py
```

```bash
pytest
```

For production inference:

```bash
python backend/app.py
```

---

# 64. Model File Policy

Do not commit unnecessary generated artifacts.

Large model files should be handled intentionally.

Before committing:

```bash
git status
```

Check whether:

```text
__pycache__/
*.pyc
logs/
temporary models
training outputs
```

are ignored.

The existing repository contains `__pycache__` content and duplicated model artifacts; clean these during the migration.

---

# 65. `.gitignore`

Ensure:

```text
__pycache__/
*.py[cod]
.venv/
venv/
.env
logs/
runs/
tensorboard/
*.tmp
```

are ignored.

If model artifacts are too large for normal Git, use an appropriate artifact/model storage strategy.

---

# 66. API Backward Compatibility

The existing extension should continue to work after Phase 1 of API migration.

Minimum compatible fields:

```json
{
  "url": "...",
  "prediction": "Safe",
  "safe": true,
  "confidence": 90.0,
  "ssl_valid": true,
  "ssl_error": null,
  "message": "..."
}
```

New fields may be added:

```text
action
risk_level
risk_factors
prediction_id
model_version
```

---

# 67. Migration Stages

## Stage 0 — Baseline

Tasks:

- [ ] Freeze current Random Forest behavior.
- [ ] Record metrics.
- [ ] Add baseline evaluation script.
- [ ] Add tests around current API.
- [ ] Clean generated files.

Success condition:

```text
Current system is reproducible.
```

---

## Stage 1 — Refactor

Tasks:

- [ ] Move feature extraction.
- [ ] Add feature validation.
- [ ] Add state builder.
- [ ] Add preprocessing/scaler.
- [ ] Preserve existing API.

Success condition:

```text
Feature extraction produces identical/compatible features.
```

---

## Stage 2 — RL Environment

Tasks:

- [ ] Implement Gymnasium environment.
- [ ] Implement observation space.
- [ ] Implement action space.
- [ ] Implement reward function.
- [ ] Implement episode lifecycle.
- [ ] Add evidence requests.
- [ ] Add environment tests.

Success condition:

```text
Environment passes tests and Gymnasium validation.
```

---

## Stage 3 — PPO Training

Tasks:

- [ ] Implement PPO trainer.
- [ ] Train on training set.
- [ ] Validate on validation set.
- [ ] Save model.
- [ ] Save scaler.
- [ ] Save metadata.

Success condition:

```text
PPO trains reproducibly without errors.
```

---

## Stage 4 — Evaluation

Tasks:

- [ ] Evaluate Random Forest.
- [ ] Evaluate PPO.
- [ ] Compare confusion matrices.
- [ ] Compare false-negative rate.
- [ ] Compare false-positive rate.
- [ ] Compare average reward.
- [ ] Tune reward if necessary.

Success condition:

```text
PPO demonstrates acceptable security performance.
```

---

## Stage 5 — Inference

Tasks:

- [ ] Implement `PhishingPredictor`.
- [ ] Load PPO once at startup.
- [ ] Integrate feature extraction.
- [ ] Integrate SSL evidence.
- [ ] Produce risk factors.
- [ ] Maintain API compatibility.

Success condition:

```text
POST /predict works using PPO.
```

---

## Stage 6 — Extension

Tasks:

- [ ] Handle `allow`.
- [ ] Handle `warn`.
- [ ] Handle `block`.
- [ ] Display risk level.
- [ ] Display useful risk signals.
- [ ] Preserve failure behavior.

Success condition:

```text
Extension works without API regressions.
```

---

## Stage 7 — Feedback

Tasks:

- [ ] Add prediction IDs.
- [ ] Add `/feedback`.
- [ ] Store feedback.
- [ ] Validate feedback.
- [ ] Add privacy controls.
- [ ] Build feedback export.

Success condition:

```text
Validated feedback can become a training source.
```

---

## Stage 8 — Shadow Mode

Tasks:

- [ ] Run PPO alongside production model.
- [ ] Log decisions.
- [ ] Compare decisions.
- [ ] Monitor latency.
- [ ] Monitor error rates.

Success condition:

```text
PPO behaves acceptably on real traffic.
```

---

## Stage 9 — Canary

Tasks:

- [ ] Enable small percentage of RL decisions.
- [ ] Monitor security metrics.
- [ ] Monitor false positives.
- [ ] Monitor false negatives.
- [ ] Maintain rollback.

Success condition:

```text
No unacceptable security regression.
```

---

## Stage 10 — Production

Tasks:

- [ ] Promote PPO.
- [ ] Keep previous model available.
- [ ] Enable monitoring.
- [ ] Enable feedback collection.
- [ ] Document model version.
- [ ] Document rollback procedure.

Success condition:

```text
PPO is the production decision policy.
```

---

# 68. Definition of Done

The migration is complete only when all of the following are true:

- [ ] Random Forest baseline is measured.
- [ ] RL environment is tested.
- [ ] PPO model is reproducible.
- [ ] Feature preprocessing is versioned.
- [ ] Test set is isolated.
- [ ] RL evaluation is completed.
- [ ] False-negative rate is acceptable.
- [ ] API compatibility is preserved.
- [ ] Browser extension works.
- [ ] Feedback system exists.
- [ ] Production learning is offline.
- [ ] Model versions are tracked.
- [ ] Rollback works.
- [ ] Monitoring exists.
- [ ] Documentation is updated.

---

# 69. Recommended Implementation Order

Do not implement all components simultaneously.

Use this exact sequence:

```text
1. Baseline metrics
        ↓
2. Feature extractor refactor
        ↓
3. Feature validation
        ↓
4. State builder
        ↓
5. Dataset quality checks
        ↓
6. Gymnasium environment
        ↓
7. Reward tests
        ↓
8. PPO training
        ↓
9. PPO evaluation
        ↓
10. Predictor abstraction
        ↓
11. Flask integration
        ↓
12. Extension compatibility
        ↓
13. Evidence gathering
        ↓
14. Feedback API
        ↓
15. Offline retraining
        ↓
16. Shadow mode
        ↓
17. Canary
        ↓
18. Production migration
```

---

# 70. First Implementation Milestone

The first coding milestone should **not** change the production model.

Implement only:

```text
features/
environment/
training/
evaluation/
tests/
```

and produce:

```text
Random Forest baseline report
PPO prototype report
```

The Flask API should continue using Random Forest.

Only after the RL model is validated should inference be migrated.

---

# 71. Expected Final Architecture

```text
                         USER
                          │
                          ▼
                 ┌────────────────┐
                 │ Chrome Extension│
                 └───────┬────────┘
                         │
                         ▼
                  ┌─────────────┐
                  │ Flask API   │
                  └──────┬──────┘
                         │
                         ▼
                ┌──────────────────┐
                │ Feature Extractor│
                └────────┬─────────┘
                         │
                         ▼
                ┌──────────────────┐
                │ Evidence Layer   │
                │                  │
                │ SSL              │
                │ DNS              │
                │ HTML             │
                │ Reputation       │
                └────────┬─────────┘
                         │
                         ▼
                ┌──────────────────┐
                │ State Builder    │
                └────────┬─────────┘
                         │
                         ▼
                ┌──────────────────┐
                │   PPO Agent      │
                │                  │
                │ Allow            │
                │ Warn             │
                │ Block            │
                │ Gather Evidence  │
                └────────┬─────────┘
                         │
                         ▼
                ┌──────────────────┐
                │ Decision Engine  │
                └────────┬─────────┘
                         │
                         ▼
                ┌──────────────────┐
                │ API Response     │
                └────────┬─────────┘
                         │
                         ▼
                    USER ACTION
                         │
                         ▼
                ┌──────────────────┐
                │ Feedback System  │
                └────────┬─────────┘
                         │
                         ▼
                ┌──────────────────┐
                │ Validation       │
                └────────┬─────────┘
                         │
                         ▼
                ┌──────────────────┐
                │ Offline Training │
                └────────┬─────────┘
                         │
                         ▼
                ┌──────────────────┐
                │ Model Evaluation │
                └────────┬─────────┘
                         │
                         ▼
                ┌──────────────────┐
                │ Model Registry   │
                └──────────────────┘
```

---

# 72. Important Security Constraint

This project is a security system.

The RL agent must never be allowed to silently learn from arbitrary production input and immediately change its behavior.

The safe learning loop is:

```text
Production
   ↓
Observe
   ↓
Collect feedback
   ↓
Validate
   ↓
Offline training
   ↓
Security evaluation
   ↓
Human/automated approval
   ↓
Deployment
```

Not:

```text
Production
   ↓
User feedback
   ↓
Immediately update model
```

---

# 73. Final Migration Goal

The final system should move from:

```text
URL
 ↓
Random Forest
 ↓
Safe / Phishing
```

to:

```text
URL
 ↓
Feature Extraction
 ↓
Evidence Collection
 ↓
State
 ↓
PPO Policy
 ↓
Allow / Warn / Block / Gather Evidence
 ↓
Risk Explanation
 ↓
Validated Feedback
 ↓
Offline Continuous Improvement
```

The Random Forest remains available as a baseline and rollback model until the RL system has demonstrated that it is safe and useful in evaluation and shadow/canary deployment.

## Final success criteria

The new system should be judged primarily on:

1. **Low phishing false-negative rate**
2. **Acceptable legitimate-site false-positive rate**
3. **Reliable inference latency**
4. **Stable behavior under missing/unavailable website evidence**
5. **Reproducible training**
6. **Safe offline learning**
7. **Explainable risk signals**
8. **Easy model rollback**
9. **Compatibility with the existing extension/API**
10. **Measurable improvement over the Random Forest baseline**

