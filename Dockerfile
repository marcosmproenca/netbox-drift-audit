FROM python:3.12-slim

WORKDIR /app

COPY audit.py /app/audit.py

ENTRYPOINT ["python", "/app/audit.py"]
