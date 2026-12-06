FROM golang:1.27 AS builder
COPY caido.patch /caido.patch
RUN git clone --depth 1 --branch v1.1.0 https://github.com/c0tton-fluff/caido-mcp-server /src && cd /src && test "$(git rev-parse HEAD)" = c426aab833b70fbc67bdbed1ecd05020dbce513a && git apply /caido.patch && CGO_ENABLED=0 go build -o /caido-mcp-server .
RUN CGO_ENABLED=0 go install github.com/tomnomnom/waybackurls@v0.1.0 && CGO_ENABLED=0 go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0

FROM kalilinux/kali-rolling
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-venv chromium ca-certificates fonts-liberation socat debianutils curl jq nmap ffuf nuclei sqlmap httpx-toolkit libnss3-tools passwd && rm -rf /var/lib/apt/lists/* && ln -s /usr/bin/httpx-toolkit /usr/local/bin/httpx
COPY --from=builder /go/bin/ /usr/local/bin/
WORKDIR /app
COPY --from=builder /caido-mcp-server .
RUN python3 -m venv /venv && /venv/bin/pip install --no-cache-dir mcp==1.30.0 nodejs-wheel
ENV PATH="/venv/bin:${PATH}" HOME=/tmp/home PYTHONDONTWRITEBYTECODE=1
COPY package*.json ./
RUN touch SCOPE.md && npm ci --ignore-scripts && useradd -U -u 10001 agent && mkdir -p /state /data /ipc && chown agent /state /data /ipc && ln -s /state/profiles profiles && ln -s /state/auth .auth && ln -s /tmp/snapshots .playwright-mcp
COPY client.py shell.py start ./
USER 10001:10001
ENTRYPOINT ["/bin/bash","/app/start"]
