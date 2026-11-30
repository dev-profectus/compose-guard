# Non-root hardened container image for compose-guard CLI
FROM python:3.13-slim

WORKDIR /app

COPY pyproject.toml LICENSE README.md ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin scanner

USER scanner
WORKDIR /scan

ENTRYPOINT ["compose-guard"]
