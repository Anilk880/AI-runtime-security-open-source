# 🚀 BPFense: AI-Driven Runtime Security for Kubernetes using eBPF

An end-to-end runtime security system for Kubernetes that combines:

- eBPF (LSM + XDP) for kernel-level observability  
- Machine Learning (Isolation Forest) for anomaly detection  
- Agentic Intelligence for stateful behavior tracking and response  

---

## 🧠 Architecture Overview

eBPF (LSM + XDP)
↓
Feature Extraction
↓
ML Inference (Isolation Forest)
↓
Decision Engine
↓
Agent Engine (stateful memory + escalation)
↓
Response Engine


---

## 🔥 Key Features

### ⚡ eBPF Runtime Monitoring
- LSM hooks for file + process activity
- XDP for high-performance network visibility

### 🤖 ML-Based Detection
- Isolation Forest anomaly detection
- Real-time inference via Python backend

### 🔀 Hybrid Detection
- Combines ML score + rule-based signals

### 🧠 Agentic Intelligence (NEW)
- Tracks behavior per Kubernetes pod
- Maintains anomaly history
- Escalates dynamically:
  - 1 anomaly → ALERT  
  - 2 anomalies → ALERT  
  - 3 anomalies → KILL POD  
- Prevents repeated enforcement using internal state

### 🚨 Automated Response
- ALERT (log)
- KILL_POD (simulated)

## ⚡ Example Output


[AI] pod=nginx-test score=0.166 severity=MEDIUM
[ACTION] ALERT

[AGENT] Escalation triggered for pod=nginx-test count=3
[AI] pod=nginx-test score=0.166 severity=HIGH
[ACTION] KILL_POD


## 🛠 Tech Stack

- eBPF (LSM, XDP)
- C (userspace + kernel)
- Python (ML inference)
- Kubernetes (k3s)
- Isolation Forest (scikit-learn)


## 🎯 Use Cases

- Sensitive file access detection (`/etc/passwd`)
- Suspicious process execution
- Anomalous network behavior
- Runtime attack detection in Kubernetes


## 📌 Status

✅ eBPF telemetry (LSM + XDP)  
✅ ML anomaly detection  
✅ Hybrid rule + ML pipeline  
✅ Agentic intelligence (stateful escalation)  
🚧 Future: risk-based scoring, correlation engine  

New feature Added

## 🔐 RSA-Based ML Model Verification (Security Core)

BPFense enforces **cryptographic integrity for ML models** using RSA digital signatures to prevent tampering and unauthorized execution.

---

### 🧠 Problem

Traditional AI systems load models directly from disk:

```text
model.pkl → loaded blindly ❌
```

This creates a major security risk:

* Model tampering
* Supply chain attacks
* Silent bypass of detection logic

---

### ✅ Solution

BPFense introduces a **trusted model loading pipeline**:

```text
model.pkl + model.sig
        ↓
Verify using public.pem (RSA)
        ↓
IF VALID  → Load model
IF INVALID → BLOCK execution 🚨
```

---

### ⚙️ How It Works

#### 🔹 Signing (Offline)

```bash
openssl dgst -sha256 -sign private.pem -out model.sig ai-engine/ml/model.pkl
```

* SHA256 hash of model is computed
* Hash is signed using private key
* Signature stored as `model.sig`

---

#### 🔹 Verification (Runtime)

* Model is read using **streaming (chunk-based)** approach
* SHA256 hash is recomputed inside OpenSSL
* Signature is verified using public key

```c
EVP_DigestVerifyUpdate(ctx, buffer, size);
EVP_DigestVerifyFinal(ctx, sig, sig_len);
```

---

### ⚡ Why Streaming Verification?

* Avoids loading full model into memory
* Works for large models (MB → GB)
* Prevents memory exhaustion / DoS attacks

---

### 🛡️ Security Guarantees

* ✔ Model integrity enforced (no modification allowed)
* ✔ Authenticity ensured (must be signed by trusted key)
* ✔ Fail-closed design (system stops on failure)
* ✔ No blind trust in filesystem

---

### 🔥 Attack Prevention

| Attack Scenario                | Result      |
| ------------------------------ | ----------- |
| Model modified                 | ❌ Blocked   |
| Malicious model injected       | ❌ Blocked   |
| Detection logic bypass attempt | ❌ Blocked   |
| Large model DoS attempt        | ❌ Mitigated |

---

### 🧠 Security Model

* Trusted: `public.pem`
* Untrusted: `model.pkl`, `model.sig`
* Trust is established **only after verification**

---

### 🚀 Impact

This introduces a **trust boundary for AI models**, similar to:

* Secure boot
* Signed container images
* Verified software supply chains

BPFense ensures that **only trusted ML models are allowed to execute at runtime**.


License
MIT License

Author:
Anil Kumar
Cybersecurity Enthusiast | eBPF | Kubernetes | AI Security
