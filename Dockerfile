# Pinned by digest, not by tag: a tag can be repointed at a different image
# without a single line of this repository changing.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv

# pip itself is the one tool in this image that does not come from the lock file:
# the base image ships its own copy. It is upgraded here at a pinned version for
# the same reason everything else is pinned. Left alone, the copy in the base is
# whatever the image was built with, which is what the image scan keeps reporting
# and what nobody can fix from this repository; left unpinned, every build would
# install a different pip and the report would change on a day nothing here did.
# 26.3.1 is the release published when this line was written, 2026-12-17.
RUN pip install --no-cache-dir --upgrade "pip==26.3.1"

# Every package, including the transitive ones, comes from the lock file with the
# hash it was resolved to. --require-hashes makes pip refuse anything that does
# not match, so a swapped or re-uploaded wheel fails the build instead of
# installing quietly.
COPY requirements.txt requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

COPY app ./app

# The gate fails an image that starts as root, so the app runs as its own user and
# owns the paths it writes: /srv for the default sqlite file (store.db, relative to
# the workdir) and /data for the volume docker-compose mounts.
RUN groupadd --gid 10001 app \
    && useradd --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
    && mkdir -p /data \
    && chown -R app:app /srv /data

USER app

EXPOSE 8000

HEALTHCHECK --interval=5s --timeout=3s --retries=10 \
    CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/health').read()"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
