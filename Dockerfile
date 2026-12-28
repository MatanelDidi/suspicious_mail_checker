FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Run as an unprivileged user: the input is hostile by definition.
RUN useradd --create-home --uid 10001 checker \
    && mkdir -p /app/data /app/auth && chown checker:checker /app/data /app/auth

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[dashboard]"

USER checker

ENTRYPOINT ["emailcheck"]
CMD ["--help"]
