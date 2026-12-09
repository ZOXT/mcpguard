FROM python:3.11-slim

WORKDIR /app
RUN pip install --no-cache-dir "mcp>=1.0.0"

COPY targets/ /app/targets/

ENV MCP_TRANSPORT=sse
ENV PORT=8000
EXPOSE 8000

CMD ["python", "targets/safe_server/server.py"]
