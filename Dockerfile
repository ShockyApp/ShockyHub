FROM python:3.13-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv
WORKDIR /app
ENV UV_PYTHON_DOWNLOADS=never UV_COMPILE_BYTECODE=1 DB_PATH=/data/shock.db
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
ARG VERSION=dev
ENV SHOCKY_VERSION=$VERSION
COPY server ./server
EXPOSE 8000
CMD ["/app/.venv/bin/uvicorn", "server.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
