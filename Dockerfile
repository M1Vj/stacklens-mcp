FROM oven/bun:1.3.7-slim

LABEL org.opencontainers.image.source="https://github.com/M1Vj/stacklens-mcp"
LABEL org.opencontainers.image.description="Deterministic tech-stack, AI-readiness, email-domain, and security-header MCP server emitting SHA-256 stacklens_receipt_v1 receipts."
LABEL org.opencontainers.image.licenses="MIT"
LABEL io.modelcontextprotocol.server.name="io.github.M1Vj/stacklens-mcp"

WORKDIR /app

COPY package.json bun.lock tsconfig.json ./
COPY LICENSE ./LICENSE
COPY packages ./packages
COPY apps ./apps

RUN bun install --frozen-lockfile --production

ENTRYPOINT ["bun", "apps/cli/src/cli.ts", "mcp-stdio"]
