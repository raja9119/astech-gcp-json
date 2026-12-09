FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8765 \
    DATA_DIR=/app/data \
    TRUST_PROXY=1

WORKDIR /app

# Create non-root user and persistent data directory
RUN groupadd --system appgroup && useradd --system --gid appgroup --create-home appuser \
    && mkdir -p /app/data && chown -R appuser:appgroup /app

COPY requirements-prod.txt .
RUN pip install --no-cache-dir -r requirements-prod.txt

COPY --chown=appuser:appgroup app ./app
COPY --chown=appuser:appgroup static ./static
COPY --chown=appuser:appgroup wsgi.py run.py ./

USER appuser

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,os; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('PORT','8765') + '/api/health', timeout=3).read()"

# Single process with 256 gthread workers so volatile RAM keys never touch disk and scale cleanly across multi-user concurrency
# Shell form (not exec-form array) so that $PORT is expanded at container start — Railway injects its own PORT value dynamically.
CMD gunicorn --bind 0.0.0.0:${PORT:-8765} -w 1 -k gthread --threads 256 --backlog 2048 --timeout 180 --keep-alive 5 wsgi:application
