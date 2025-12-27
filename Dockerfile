FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Dépendances système minimales (utile si pandas/numpy ont besoin de libs)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# Copier ton projet (respecte ta structure)
COPY . .

# Dossier uploads
RUN mkdir -p /app/uploads

EXPOSE 5000

# Lancer Flask en mode production
CMD ["gunicorn", "-w", "2", "-b", "0.0.0.0:5000", "app:app"]
