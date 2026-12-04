FROM node:24-trixie-slim

WORKDIR /opt/pqc
ENV NODE_ENV=production

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
    && npm cache clean --force

COPY src/ ./src/
COPY knowledge/ ./knowledge/
COPY LICENSE ./

WORKDIR /workspace
USER node
ENTRYPOINT ["node", "/opt/pqc/src/cli.js"]
CMD ["serve"]
