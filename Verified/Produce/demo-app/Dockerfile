# Verifizierbare Variante (AN3): Basis-Image per Digest, Installation nur nach Lockfile
FROM node:20-alpine@sha256:fb4cd12c85ee03686f6af5362a0b0d56d50c58a04632e6c0fb8363f609372293

WORKDIR /app

COPY package.json package-lock.json .npmrc ./
RUN npm ci

COPY server.js ./

EXPOSE 3000

CMD ["node", "server.js"]
