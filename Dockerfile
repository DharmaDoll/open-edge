# Rebuild the tagged source with a patched Go standard library.
FROM golang:1.26.10-bookworm@sha256:5de7c99eb78ca5e515a4c340235d0955ec5964a5071c492c15503d7c267da473 AS dnsx-build
RUN CGO_ENABLED=0 go install -trimpath github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1

FROM python:3.12-slim-bookworm@sha256:e697c81897302a4c4333bade000d98038fbb21eb064f8ee1fd42d02ebcd9d337 AS tools
WORKDIR /build
ADD https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_linux_amd64.zip subfinder_2.17.0_linux_amd64.zip
ADD https://github.com/projectdiscovery/httpx/releases/download/v1.12.0/httpx_1.12.0_linux_amd64.zip httpx_1.12.0_linux_amd64.zip
ADD https://github.com/projectdiscovery/naabu/releases/download/v2.7.0/naabu_2.7.0_linux_amd64.zip naabu_2.7.0_linux_amd64.zip
RUN echo 'a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37  subfinder_2.17.0_linux_amd64.zip' | sha256sum -c - && python -m zipfile -e subfinder_2.17.0_linux_amd64.zip /build/subfinder-release && install -m 0755 /build/subfinder-release/subfinder /usr/local/bin/subfinder && \
    echo '9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76  httpx_1.12.0_linux_amd64.zip' | sha256sum -c - && python -m zipfile -e httpx_1.12.0_linux_amd64.zip /build/httpx-release && install -m 0755 /build/httpx-release/httpx /usr/local/bin/httpx && \
    echo '0cc77c0ca32d2f519ffbaa7665bb0e7c88c40753ab22f03551d453a1a823e9f0  naabu_2.7.0_linux_amd64.zip' | sha256sum -c - && python -m zipfile -e naabu_2.7.0_linux_amd64.zip /build/naabu-release && install -m 0755 /build/naabu-release/naabu /usr/local/bin/naabu

FROM python:3.12-slim-bookworm@sha256:e697c81897302a4c4333bade000d98038fbb21eb064f8ee1fd42d02ebcd9d337
LABEL org.opencontainers.image.source="https://github.com/DharmaDoll/open-edge"
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
COPY --from=dnsx-build /go/bin/dnsx /usr/local/bin/dnsx
COPY --from=tools /usr/local/bin/subfinder /usr/local/bin/naabu /usr/local/bin/httpx /usr/local/bin/
COPY open_edge/ open_edge/
COPY fixtures/ fixtures/
COPY config/docker.example.toml config/docker.example.toml
RUN python -m open_edge tools-lock --config config/docker.example.toml --output config/tools.lock.json
USER 1000:1000
ENTRYPOINT ["python","-m","open_edge"]
