FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 SENTINEL_DATA=/tmp/sentinel-data PORT=8080
WORKDIR /app
COPY sentinel/ sentinel/
COPY static/ static/
COPY server.py eval.py ./
RUN useradd -m app && chown -R app /app
USER app
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8080/healthz')" || exit 1
CMD ["python", "server.py"]
