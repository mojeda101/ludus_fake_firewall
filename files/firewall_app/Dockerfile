FROM python:3.12-slim

LABEL maintainer="mojeda101"
LABEL description="Fake mfa-sense Firewall GUI - Ludus CTF companion role"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# iptables needed for the actual rule management feature
RUN apt-get update && apt-get install -y --no-install-recommends \
    iptables \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

EXPOSE 9443

CMD ["gunicorn", "--bind", "0.0.0.0:9443", "--workers", "2", "--timeout", "60", "app:app"]
