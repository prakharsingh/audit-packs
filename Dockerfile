FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends git curl && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# ── Third-party security scanners (heavy, infrequently updated) ──────────────
# Install pinned checkov and semgrep before copying our source so that
# source-code edits don't invalidate this expensive layer.
RUN pip install --no-cache-dir "checkov==3.2.241" "semgrep==1.100.0"

# trivy v0.69.2 — use versioned release tarball (not main-branch installer)
RUN curl -sfL "https://github.com/aquasecurity/trivy/releases/download/v0.69.2/trivy_0.69.2_Linux-64bit.tar.gz" \
    | tar -xz -C /usr/local/bin trivy

# tfsec v1.28.6
RUN curl -sfL "https://github.com/aquasecurity/tfsec/releases/download/v1.28.6/tfsec-linux-amd64" \
    -o /usr/local/bin/tfsec && chmod +x /usr/local/bin/tfsec

# gitleaks v8.18.2
RUN curl -sfL "https://github.com/gitleaks/gitleaks/releases/download/v8.18.2/gitleaks_8.18.2_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks

# ── Our packages (frequently updated) ────────────────────────────────────────
COPY packages ./packages
COPY packs ./packs
COPY rules ./rules

ARG INSTALL_AI=false
# Install packages/ai first so packages/action's audit-packs-ai dependency is
# satisfied from the local tree rather than resolved from PyPI (which breaks
# offline builds and creates a chicken-and-egg problem on the first release).
RUN pip install --no-cache-dir \
    packages/core \
    packages/mapping \
    packages/evidence \
    && if [ "$INSTALL_AI" = "true" ]; then pip install --no-cache-dir "packages/ai[ai]"; else pip install --no-cache-dir packages/ai; fi \
    && pip install --no-cache-dir packages/action

ENV PACKS_DIR=/app/packs RULES_PATH=/app/rules
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
