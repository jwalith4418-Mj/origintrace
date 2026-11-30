FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY origintrace ./origintrace

RUN python -m pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin trace \
    && chown -R trace:trace /app

USER trace

ENTRYPOINT ["origintrace"]
CMD ["--help"]
