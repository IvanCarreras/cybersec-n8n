FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir requests feedparser

COPY scripts/cybersec_scraper.py /app/cybersec_scraper.py
COPY scripts/server.py /app/server.py

EXPOSE 8080

CMD ["python3", "server.py"]
