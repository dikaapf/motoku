# ── FlatScan engine for the APK Scanner (pure Go, no module dependencies) ──
FROM golang:1.25-trixie AS flatscan
ARG FLATSCAN_REPO=https://github.com/dikaapf/FlatScan.git
ARG FLATSCAN_REF=add378f3536de98b2b90c20113e27a87298284aa
WORKDIR /src
RUN git init -q && git fetch -q --depth 1 "$FLATSCAN_REPO" "$FLATSCAN_REF" && git checkout -q FETCH_HEAD
COPY scripts/patch_flatscan.sh /usr/local/bin/patch_flatscan.sh
RUN patch_flatscan.sh /src
RUN cd "source go" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/flatscan . \
    && /out/flatscan --version
# apkeep for the APK Downloader (pinned release, SHA-256 verified)
COPY scripts/install_apkeep.sh /usr/local/bin/install_apkeep.sh
RUN install_apkeep.sh /out/apkeep
# APKEditor + apksigner jars for the APK Converter (pinned / apt-signed)
COPY scripts/install_apk_converter.sh /usr/local/bin/install_apk_converter.sh
RUN apt-get update && install_apk_converter.sh /out/apk-converter && rm -rf /var/lib/apt/lists/*
# jadx for the APK Decompiler (pinned release, SHA-256 verified)
COPY scripts/install_jadx.sh /usr/local/bin/install_jadx.sh
RUN install_jadx.sh /out/jadx

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MOTOKU_HOST=0.0.0.0 \
    MOTOKU_PORT=5000

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        libxml2-dev \
        libxslt1-dev \
        whois \
        nmap \
        chromium \
        libimage-exiftool-perl \
        tesseract-ocr \
        tesseract-ocr-ind \
        fonts-liberation \
        openjdk-21-jre-headless \
    && rm -rf /var/lib/apt/lists/*

COPY --from=flatscan /out/flatscan /usr/local/bin/flatscan
COPY --from=flatscan /out/apkeep /usr/local/bin/apkeep
COPY --from=flatscan /out/apk-converter /usr/local/share/apk-converter
COPY --from=flatscan /out/jadx /usr/local/share/jadx
COPY --from=flatscan /src/plugins/android-risk.rule /usr/local/share/flatscan/android-risk.rule

COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY . .

RUN mkdir -p data \
    && useradd --create-home appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/readyz', timeout=4).status == 200 else 1)"

ENV MOTOKU_CHROMIUM_PATH=/usr/bin/chromium

# gthread workers keep Server-Sent Events progress streams from blocking requests.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--worker-class", "gthread", \
     "--threads", "16", "--timeout", "120", "app:app"]
