FROM python:3.11-slim

# Set INSTALL_LOCAL_NLP=true at build time if you want local PyTorch/Transformers inside the image.
# Default (false) builds a lightweight, portable CPU image that runs offline ML/XAI/TF-IDF RAG
# and supports cloud reasoning APIs or host Ollama with minimal disk footprint.
ARG INSTALL_LOCAL_NLP=false

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    STREAMLIT_SERVER_HEADLESS=true \
    STREAMLIT_SERVER_ADDRESS=0.0.0.0 \
    STREAMLIT_SERVER_PORT=8501 \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false \
    HOME=/home/appuser \
    HF_HOME=/home/appuser/.cache/huggingface

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        libgomp1 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install core portable Python runtime dependencies (matching requirements.txt)
RUN pip install --upgrade pip && \
    pip install \
        "scikit-learn>=1.5.0" \
        "numpy>=1.26.0" \
        "pandas>=2.2.0" \
        "scipy>=1.13.0" \
        "joblib>=1.4.0" \
        "fastapi>=0.115.0" \
        "uvicorn[standard]>=0.30.0" \
        "pydantic>=2.7.0" \
        "streamlit>=1.38.0" \
        "PyYAML>=6.0.1" \
        "httpx>=0.27.0" \
        "altair>=5.0.0" \
        "huggingface_hub>=0.26.0" \
        "pytest>=8.0.0,<9.0.0"

# Optionally install CPU-only PyTorch + Transformers for local encoder mode
RUN if [ "$INSTALL_LOCAL_NLP" = "true" ]; then \
        ARCH="$(uname -m)"; \
        if [ "$ARCH" = "x86_64" ]; then \
            pip install "torch>=2.1.0" --index-url https://download.pytorch.org/whl/cpu; \
        else \
            pip install "torch>=2.1.0"; \
        fi; \
        pip install "transformers>=4.46.0" "sentence-transformers>=3.0.0"; \
    fi

# Copy application code, config, models, and knowledge assets
COPY config.yaml requirements.txt ./
COPY cyberflux/ ./cyberflux/
COPY api/ ./api/
COPY ui/ ./ui/
COPY data/ ./data/
COPY scripts/ ./scripts/
COPY tests/ ./tests/

# Create non-root user and ensure writable paths for audit SQLite DB and optional model cache
RUN useradd --create-home --shell /bin/bash appuser && \
    mkdir -p /home/appuser/.cache/huggingface && \
    chown -R appuser:appuser /app /home/appuser

USER appuser

EXPOSE 8501 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=3)" || exit 1

CMD ["streamlit", "run", "ui/app.py", "--server.port=8501", "--server.address=0.0.0.0"]
