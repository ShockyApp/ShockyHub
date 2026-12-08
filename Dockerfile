# --- build the generic firmware for every chip in platformio.ini; the web UI flashes the right one over Web Serial ---
FROM python:3.13-slim AS firmware
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv
ENV PATH=/root/.local/bin:$PATH
RUN uv tool install platformio
WORKDIR /fw
COPY firmware/platformio.ini ./
RUN pio pkg install  # toolchain + libs in their own layer, so source edits don't re-download them
COPY firmware/src ./src
RUN pio run && mkdir /out && for env in .pio/build/*/; do \
      mkdir /out/$(basename $env) && cp $env/bootloader.bin $env/partitions.bin $env/firmware.bin /out/$(basename $env)/; done \
 && cp /root/.platformio/packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin /out/
COPY firmware/manifest.json /out/

# --- server ---
FROM python:3.13-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/uv
WORKDIR /app
ENV UV_PYTHON_DOWNLOADS=never UV_COMPILE_BYTECODE=1 DB_PATH=/data/shock.db FIRMWARE_DIR=/app/firmware
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY --from=firmware /out ./firmware
COPY server ./server
EXPOSE 8000
CMD ["/app/.venv/bin/uvicorn", "server.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
