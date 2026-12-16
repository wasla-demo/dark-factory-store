# The container the private suite runs in. It carries pytest and whatever the
# suite imports; it carries no credentials, no holdout code and no network route
# of its own (it joins the app container's network namespace at run time).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN pip install --no-cache-dir pytest==8.3.4 requests==2.32.3

WORKDIR /work
