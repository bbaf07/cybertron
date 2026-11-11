FROM python:3.11-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cybertron/ cybertron/
COPY dashboard/ dashboard/
COPY config/ config/
COPY tests/ tests/

# Prépare le laboratoire (journaux simulés, modèle v1, mesures avant / après) au premier lancement
CMD ["sh", "-c", "[ -f data/models/anomaly_current.joblib ] || python -m cybertron demo; streamlit run dashboard/app.py --server.address=0.0.0.0 --server.port=8501 --server.headless=true"]
