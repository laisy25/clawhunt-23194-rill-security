# RILL task environment: Python 3.12 standard library only, no network.
# The starter workspace is copied to /app; both the candidate and the
# verifier run inside this image.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0

WORKDIR /app

COPY workspace/ /app/

RUN python3 -m compileall -q /app/rill
