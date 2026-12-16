# The judge service itself. It does not run the tests: it starts sibling
# containers on the host's docker daemon, which is why docker-compose mounts the
# socket and why the holdout and data paths must be identical inside and out.
FROM python:3.12-slim

ARG DOCKER_CLI_VERSION=27.3.1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL "https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_CLI_VERSION}.tgz" \
      | tar -xz --strip-components=1 -C /usr/local/bin docker/docker \
 && docker --version

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY service ./service

# The pinned semgrep rules travel with the judge. A pull request cannot change
# them (the workflow refuses a pull request that touches judge/ without the
# label), and the judge verifies them against judge/rules/semgrep/LOCK.json before
# every scan, so a rule that was not reviewed cannot reach a verdict.
COPY rules ./rules

# Mints the installation token the check run needs. JUDGE_GITHUB_TOKEN_COMMAND
# points at it; it is standard-library Python, so nothing is installed for it.
COPY scripts/mint-installation-token /usr/local/bin/mint-installation-token
RUN chmod 755 /usr/local/bin/mint-installation-token

EXPOSE 8080

HEALTHCHECK --interval=20s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4).read()"

CMD ["python", "-m", "uvicorn", "service.main:app", "--host", "0.0.0.0", "--port", "8080"]
