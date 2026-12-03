# syntax=docker/dockerfile:1.7

# Stage 1: Build Go 1.26 live TLS/SSH/MX probe engine (zero external deps)
FROM golang:1.26-alpine AS probe-builder
WORKDIR /src/probe
COPY probe/go.mod ./
COPY probe/*.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/pqcheck-probe .

# Stage 2: Build static Vite + React + Tailwind frontend
FROM node:22-alpine AS web-builder
WORKDIR /src
ARG PUBLIC_PROBE_API_URL=same-origin
ENV PUBLIC_PROBE_API_URL=${PUBLIC_PROBE_API_URL}
COPY data/ ./data/
COPY web/package.json web/package-lock.json* ./web/
WORKDIR /src/web
RUN npm ci || npm install
COPY web/ ./
RUN npm run build

# Target A: Standalone Go Probe API (ideal for Railway / Fly.io)
FROM alpine:3.21 AS probe
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=probe-builder /out/pqcheck-probe /usr/local/bin/pqcheck-probe
COPY data/saas-index-2026-12-03.json /app/data/saas-index-2026-12-03.json
ENV PORT=4322
ENV PQCHECK_INDEX_PATH=/app/data/saas-index-2026-12-03.json
EXPOSE 4322
USER nobody
ENTRYPOINT ["/usr/local/bin/pqcheck-probe", "-mode=serve"]

# Target B: Static Web Frontend + /api/ Reverse Proxy (for Docker Compose)
FROM nginx:1.27-alpine AS web
COPY --from=web-builder /src/web/dist /usr/share/nginx/html
COPY web/nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
