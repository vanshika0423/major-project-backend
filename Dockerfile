# QuantumSentinel IDS — Dockerfile
FROM python:3.11-slim

WORKDIR /app

# System dependencies (libmagic for MIME detection)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code
COPY backend/ ./backend/
COPY ml_training/ ./ml_training/

# Non-root user
RUN adduser --disabled-password --gecos "" qsuser
USER qsuser

EXPOSE 8000

CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
