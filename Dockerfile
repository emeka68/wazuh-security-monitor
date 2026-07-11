FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd --create-home --shell /usr/sbin/nologin monitor \
    && chown -R monitor:monitor /app
USER monitor

VOLUME ["/app/data"]
ENV WAZUH_DB_PATH=/app/data/wazuh_alerts.db

ENTRYPOINT ["python", "monitor.py"]
CMD ["--interval", "15", "--min-severity", "medium"]
