FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY baseguard402_mcp ./baseguard402_mcp
RUN pip install --no-cache-dir --no-deps .
ENV BASEGUARD402_BASE_URL="https://x402.baseguard402.xyz"
ENTRYPOINT ["python3", "-m", "baseguard402_mcp.server"]
