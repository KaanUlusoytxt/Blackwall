# Blackwall, headless: proxy on :8080, web UI on :8000.
#   docker build -t blackwall .
#   docker network create blackwall-net     # its own network: no other container reaches :8080 / :8081
#   docker run --rm --network blackwall-net -p 127.0.0.1:8000:8000 -p 127.0.0.1:8080:8080 -v blackwall-data:/data blackwall
FROM python:3.12-slim

# Chromium is used by the DOM scanner, JS crawl and CSTI checks (~400 MB of the image;
# build with --build-arg WITH_CHROMIUM=0 for a slim image without those features).
ARG WITH_CHROMIUM=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends tini ca-certificates \
    && if [ "$WITH_CHROMIUM" = "1" ]; then apt-get install -y --no-install-recommends chromium fonts-liberation; fi \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY blackwall ./blackwall
RUN pip install --no-cache-dir . && rm -rf /src

# Non-root user. /data holds the DB, config, token, projects, plugins AND the mitmproxy CA
# (~/.mitmproxy, because HOME=/data), so one volume keeps everything.
RUN useradd --uid 1000 --create-home --home-dir /data blackwall \
    && chown blackwall /data
USER blackwall
# BLACKWALL_CHROME_NO_SANDBOX=1: Docker's default seccomp profile refuses the user namespaces Chromium's sandbox
# needs. See README ("Docker"): a seccomp profile that allows them plus -e BLACKWALL_CHROME_NO_SANDBOX=0 keeps it.
ENV HOME=/data \
    BLACKWALL_HOME=/data \
    BLACKWALL_LISTEN_HOST=0.0.0.0 \
    BLACKWALL_CHROME_NO_SANDBOX=1 \
    PYTHONUNBUFFERED=1
VOLUME /data
WORKDIR /data
EXPOSE 8000 8080

ENTRYPOINT ["tini", "--", "blackwall", "--headless"]
