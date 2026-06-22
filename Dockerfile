# ── Anti-Shadow AI Secure Gateway — HuggingFace Spaces Docker image ──────────
# HF Spaces runs as non-root user 1000. Port 7860 is the required entrypoint.

FROM python:3.11-slim

# System deps for spaCy / Presidio
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc g++ libffi-dev curl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies first (layer-cached)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Download spaCy English model (required by Presidio)
RUN python -m spacy download en_core_web_sm

# Copy application code
COPY app/    ./app/
COPY static/ ./static/

# Create data directory for SQLite audit log
RUN mkdir -p /app/data && chmod 777 /app/data

# HuggingFace Spaces runs as UID 1000
RUN useradd -m -u 1000 appuser && chown -R appuser /app
USER appuser

# Expose the HF Spaces port
EXPOSE 7860

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
  CMD curl -f http://localhost:7860/api/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "7860", "--workers", "1"]
