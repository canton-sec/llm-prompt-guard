FROM python:3.12-slim

LABEL org.opencontainers.image.description="LLM Prompt Guard — Prompt injection detection for CI/CD"
LABEL org.opencontainers.image.source="https://github.com/user/llm-prompt-guard"

COPY src/ /app/src/
COPY pyproject.toml /app/

WORKDIR /app
RUN pip install --no-cache-dir -e .

COPY action/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
