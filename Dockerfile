# =============================================================================
# IRONCLAD-SOC-IDS Dockerfile
# Tactical Military Network Intrusion Detection & C2 Threat Hunter
# Target: DGIS & Military Tactical Cyber Operations
# =============================================================================

FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    STREAMLIT_SERVER_PORT=8501 \
    STREAMLIT_SERVER_ADDRESS=0.0.0.0 \
    STREAMLIT_SERVER_HEADLESS=true

WORKDIR /app

# Install minimal OS dependencies for network telemetry & firewall simulation
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev \
    iptables \
    curl \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application codebase and artifacts
COPY . .

# Run test suite to verify build integrity
RUN pytest tests/ -v

# Expose Streamlit SOC dashboard port
EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8501/_stcore/health || exit 1

# Launch the Tactical SOC Console
ENTRYPOINT ["streamlit", "run", "dashboard/soc_console.py"]
