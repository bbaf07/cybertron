FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cybertron/ cybertron/
COPY config/ config/
COPY tests/ tests/

# Utilisateur sans privilèges ; le volume des données lui appartient
RUN useradd --create-home --uid 10001 cybertron && mkdir -p data && chown -R cybertron:cybertron /app
USER cybertron

EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=5s --start-period=90s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/healthz', timeout=4)" || exit 1

# Prépare le laboratoire (journaux simulés, modèle v1, mesures avant / après) au premier lancement.
# Un seul worker : l'agent et la journée simulée vivent en mémoire ; les requêtes parallèles passent par les threads.
CMD ["sh", "-c", "[ -f data/models/anomaly_current.joblib ] || python -m cybertron demo; exec gunicorn --workers 1 --threads 8 --timeout 120 --bind 0.0.0.0:8501 'cybertron.web:create_app()'"]
