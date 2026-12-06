FROM golang:1.27@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS builder
COPY caido.patch /caido.patch
RUN git clone --depth 1 --branch v1.1.0 https://github.com/c0tton-fluff/caido-mcp-server /src \
    && cd /src \
    && test "$(git rev-parse HEAD)" = c426aab833b70fbc67bdbed1ecd05020dbce513a \
    && git apply /caido.patch \
    && CGO_ENABLED=0 go build -o /caido-mcp-server .
RUN CGO_ENABLED=0 GOSUMDB=sum.golang.org go install github.com/tomnomnom/waybackurls@v0.1.0 \
    && CGO_ENABLED=0 GOSUMDB=sum.golang.org go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0

FROM kalilinux/kali-rolling@sha256:007d88a0c53beea522372fcb259cf07e2134e1fbeb10ac5dcfdaf2b56a3ee8cd AS base
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3-venv ca-certificates socat passwd \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -U -u 10001 agent \
    && mkdir -p /app /state /data /ipc \
    && chown 10001:10001 /state /data /ipc
WORKDIR /app
ENV PATH="/venv/bin:${PATH}" HOME=/tmp/home PYTHONDONTWRITEBYTECODE=1

FROM base AS shell
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        curl jq nmap ffuf nuclei sqlmap httpx-toolkit \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/httpx-toolkit /usr/local/bin/httpx
COPY --from=builder /go/bin/ /usr/local/bin/
COPY requirements.txt /tmp/requirements.txt
RUN grep -vE '^nodejs-wheel(-binaries)?==' /tmp/requirements.txt > /tmp/requirements-shell.txt \
    && python3 -m venv /venv \
    && /venv/bin/pip install --no-cache-dir -r /tmp/requirements-shell.txt \
    && rm -f /tmp/requirements.txt /tmp/requirements-shell.txt
COPY shell.py start ./
RUN chmod 0755 /app/start
USER 10001:10001
ENTRYPOINT ["/bin/bash", "/app/start"]

FROM base AS client
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        chromium fonts-liberation libnss3-tools \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /caido-mcp-server ./
COPY requirements.txt ./
RUN python3 -m venv /venv \
    && /venv/bin/pip install --no-cache-dir -r requirements.txt
COPY package.json package-lock.json ./
RUN touch SCOPE.md \
    && npm ci --ignore-scripts \
    && ln -s /state/profiles profiles \
    && ln -s /state/auth .auth \
    && ln -s /tmp/snapshots .playwright-mcp
COPY qwen_common.py client.py caido-check.py start ./
COPY qwen_client/ ./qwen_client/
RUN chmod 0755 /app/start
USER 10001:10001
ENTRYPOINT ["/bin/bash", "/app/start"]

FROM client AS full
USER 0:0
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        curl jq nmap ffuf nuclei sqlmap httpx-toolkit \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/httpx-toolkit /usr/local/bin/httpx
COPY --from=builder /go/bin/ /usr/local/bin/
COPY shell.py ./
RUN chmod 0755 /app/start
USER 10001:10001
ENTRYPOINT ["/bin/bash", "/app/start"]
