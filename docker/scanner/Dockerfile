FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
      git curl ca-certificates unzip tar cppcheck nodejs npm \
    && rm -rf /var/lib/apt/lists/*

# Opengrep (SAST engine, LGPL 2.1), installed via the official script
RUN mkdir -p /opt/og \
    && curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | HOME=/opt/og bash \
    && ln -s "$(find /opt/og/.opengrep -type f -name opengrep | head -n 1)" /usr/local/bin/opengrep \
    && chmod -R a+rX /opt/og

# Python SAST
RUN pip install --no-cache-dir bandit pytest coverage

# JS/TS SAST (ESLint + security plugin, TypeScript parser)
RUN npm install --prefix /opt/eslint --no-audit --no-fund \
      eslint@8.57.1 eslint-plugin-security@1.7.1 @typescript-eslint/parser@8 typescript@5
COPY eslintrc.json /opt/eslint/eslintrc.json

COPY extract.py run_test.py /opt/jeda/

# Run as non-root
RUN useradd -m scanner

RUN ARCH=$(dpkg --print-architecture) \
    && curl -fsSL -o /usr/local/bin/osv-scanner \
       "https://github.com/google/osv-scanner/releases/latest/download/osv-scanner_linux_${ARCH}" \
    && chmod +x /usr/local/bin/osv-scanner
    
ARG GITLEAKS_VERSION=8.30.1
RUN ARCH=$(dpkg --print-architecture) \
    && case "$ARCH" in amd64) GL=x64 ;; arm64) GL=arm64 ;; *) echo "unsupported arch" && exit 1 ;; esac \
    && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL}.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks \
    && gitleaks version

USER scanner
WORKDIR /src