FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cybertron/ cybertron/
COPY dashboard/ dashboard/
COPY config/ config/
COPY tests/ tests/
COPY .streamlit/ .streamlit/

# Utilisateur sans privilèges ; le volume des données lui appartient
RUN useradd --create-home --uid 10001 cybertron && mkdir -p data && chown -R cybertron:cybertron /app
USER cybertron

EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=5s --start-period=90s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=4)" || exit 1

# Prépare le laboratoire (journaux simulés, modèle v1, mesures avant / après) au premier lancement.
# browser.serverAddress évite que Streamlit interroge un service externe pour trouver son adresse publique.
CMD ["sh", "-c", "[ -f data/models/anomaly_current.joblib ] || python -m cybertron demo; exec streamlit run dashboard/app.py --server.address=0.0.0.0 --server.port=8501 --server.headless=true --browser.serverAddress=127.0.0.1 --browser.serverPort=8501"]
