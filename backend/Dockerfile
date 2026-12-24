FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    g++ make pkg-config libsodium-dev python3 python3-venv python3-pip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Build native C++ CR-v1 core & CLI
COPY Makefile ./
COPY src ./src
RUN make build/receipt_cli

# Install Python backend
COPY backend/requirements.txt ./backend/requirements.txt
RUN python3 -m pip install --no-cache-dir --break-system-packages -r backend/requirements.txt psycopg2-binary

COPY backend/app ./backend/app

ENV RECEIPT_CLI_PATH=/app/build/receipt_cli
ENV KEYS_DIR=/var/lib/unforged/keys

RUN mkdir -p /var/lib/unforged/keys /app/backend/data && chmod 700 /var/lib/unforged/keys

WORKDIR /app/backend
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
