# MCP Hub 网关镜像：构建上下文为仓库根目录（见 deploy/compose.yaml）
FROM oven/bun:1.4.5-slim

WORKDIR /app

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production

COPY src ./src
COPY tsconfig.json ./

# 非 root 用户运行；数据目录挂载独立卷，配置目录仅只读挂载
RUN mkdir -p /data /app/config && chown bun:bun /data

USER bun

ENV NODE_ENV=production \
    HUB_HOST=0.0.0.0 \
    HUB_PORT=17930 \
    HUB_DB_PATH=/data/hub.sqlite \
    HUB_CONFIG=/app/config/servers.json

EXPOSE 17930

CMD ["bun", "run", "gateway"]
