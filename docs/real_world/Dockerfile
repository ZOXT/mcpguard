# Image for scanning MCP reference servers with `mcpguard scan --isolate --isolate-image`.
# Contains Node (filesystem, memory servers), Python (fetch, git, time servers, and the
# `python` binary the SSRF canary container needs), and git.
# Build: docker build -t mcpguard-realworld -f docs/real_world/Dockerfile docs/real_world
FROM node:22-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pip git \
    && ln -s /usr/bin/python3 /usr/local/bin/python && rm -rf /var/lib/apt/lists/*
RUN npm install -g @modelcontextprotocol/server-filesystem @modelcontextprotocol/server-memory \
    && npm cache clean --force
RUN pip3 install --no-cache-dir --break-system-packages mcp-server-fetch mcp-server-git mcp-server-time
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MEMORY_FILE_PATH=/tmp/memory.json
