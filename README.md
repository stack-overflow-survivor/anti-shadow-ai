---
title: Anti-Shadow AI Secure Gateway
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: docker
pinned: true
short_description: Intercepts LLM API calls and auto-redacts sensitive data
---

# 🛡️ Anti-Shadow AI — Secure LLM Gateway

> A lightweight middleware proxy that intercepts all outbound LLM API requests, automatically detecting and redacting sensitive data **before it ever leaves your network**.

[![HuggingFace Spaces](https://img.shields.io/badge/🤗-Live%20Demo-yellow)](https://huggingface.co/spaces/Darkweb007/anti-shadow-ai)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-blue)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-green)](https://fastapi.tiangolo.com)

---

## The Problem

Employees daily copy production code, customer PII, financial records, and API keys into public AI tools — causing massive compliance failures and data breaches. This is called **"Shadow AI"** and it's the #1 enterprise AI security risk in 2025.

## What This Builds

A **drop-in proxy** that sits between your employees' AI tools and the internet:

```
Employee laptop → [Anti-Shadow AI Gateway] → OpenAI / Anthropic
                         ↓
                   Detect & Redact:
                   ✂️ API keys, AWS creds
                   ✂️ SSNs, credit cards, PHI
                   ✂️ JWT tokens, private keys
                   ✂️ DB connection strings
                   ✂️ Internal hostnames
                   🚫 Block critical leaks
```

---

## Detection Layers

| Layer | Technology | What it catches |
|-------|-----------|----------------|
| **Regex Engine** | 30+ custom patterns | API keys, credit cards, SSNs, AWS creds, JWTs, private keys, DB URLs, PHI codes |
| **NER (Presidio)** | Microsoft Presidio + spaCy | Persons, emails, phones, locations, IBANs, crypto addresses |
| **Entropy Scanner** | Shannon entropy analysis | Novel/unknown secrets that look random (base64 tokens, hashes) |

---

## Quickstart

### Run locally

```bash
git clone https://github.com/Darkweb007/anti-shadow-ai
cd anti-shadow-ai
pip install -r requirements.txt
python -m spacy download en_core_web_sm

cp .env.example .env
# Edit .env — set OPENAI_API_KEY

uvicorn app.main:app --port 7860 --reload
```

Open **http://localhost:7860** for the live dashboard.

### Point your LLM SDK at the gateway

```python
from openai import OpenAI

# Change base_url — everything else stays the same
client = OpenAI(
    base_url="http://localhost:7860/v1",
    api_key="gw-demo-key-1234"   # gateway key, not your real OpenAI key
)

response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Your message here"}]
)
```

### Docker

```bash
docker build -t anti-shadow-ai .
docker run -p 7860:7860 \
  -e OPENAI_API_KEY=sk-your-key \
  -e GATEWAY_API_KEYS=gw-corp-key-001 \
  anti-shadow-ai
```

---

## API Reference

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Live security dashboard |
| `/v1/chat/completions` | POST | OpenAI-compatible proxy |
| `/api/scan` | POST | Test the scanner (no forwarding) |
| `/api/stats` | GET | Aggregate statistics |
| `/api/audit` | GET | Recent audit log |
| `/api/health` | GET | Health check |
| `/ws/live` | WS | Real-time request feed |
| `/docs` | GET | Swagger UI |

---

## Redaction Policy

Configure per-entity-type policies in `.env`:

| Mode | Behaviour | Default for |
|------|-----------|-------------|
| `block` | Reject the entire request (403) | API keys, private keys, JWTs, AWS creds |
| `redact` | Replace with `[TYPE_REDACTED]` | Credit cards, SSNs, PHI |
| `mask` | Partial reveal `sk-****...abcd` | Emails, phone numbers |

---

## Architecture

```
FastAPI Gateway (app/main.py)
├── detector.py     — 3-layer detection (regex + Presidio + entropy)
├── redactor.py     — Per-entity policy enforcement
├── proxy.py        — Async HTTP forwarding (httpx)
├── audit.py        — SQLite audit log (aiosqlite)
├── config.py       — Pydantic Settings
└── models.py       — Typed request/response schemas

static/index.html   — Real-time WebSocket dashboard
Dockerfile          — HuggingFace Spaces (port 7860)
```

---

## Detected Entity Types (30+)

`OPENAI_API_KEY` · `ANTHROPIC_API_KEY` · `GITHUB_TOKEN` · `SLACK_TOKEN` · `STRIPE_API_KEY` · `AWS_ACCESS_KEY` · `AWS_SECRET_KEY` · `AWS_ARN` · `CREDIT_CARD` · `IBAN` · `US_SSN` · `US_PASSPORT` · `PRIVATE_KEY` · `JWT_TOKEN` · `CRYPTO_WALLET` · `DATABASE_CONNECTION` · `GENERIC_PASSWORD` · `EMAIL_ADDRESS` · `PHONE_NUMBER` · `NPI_NUMBER` · `DEA_NUMBER` · `ICD_CODE` · `INTERNAL_HOSTNAME` · `HIGH_ENTROPY_SECRET` + Presidio: `PERSON` · `LOCATION` · `IP_ADDRESS` · `IBAN_CODE` · `MEDICAL_LICENSE`

---

## HuggingFace Deployment

This repo ships a `Dockerfile` configured for HF Spaces (port 7860).

1. Create a new **Docker** Space at huggingface.co/spaces
2. Push this repo: `git push hf main`
3. Set secrets in Space settings: `OPENAI_API_KEY`, `GATEWAY_API_KEYS`
4. The Space builds automatically and the dashboard goes live

---

## License

MIT — built for portfolio demonstration and educational use.
