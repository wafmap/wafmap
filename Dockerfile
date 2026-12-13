# wafmap in a container: CLI by default, web UI with "gui".
#
#   docker build -t wafmap .
#   docker run --rm -it wafmap discover example.com
#   docker run --rm -it -p 127.0.0.1:8000:8000 wafmap gui

FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE MANIFEST.in ./
COPY wafmap ./wafmap
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /dist .

FROM python:3.13-slim
LABEL org.opencontainers.image.title="wafmap" \
      org.opencontainers.image.description="Map the CDN, WAF and bot protection in front of a site." \
      org.opencontainers.image.source="https://github.com/wafmap/wafmap" \
      org.opencontainers.image.licenses="FSL-1.1-ALv2"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
COPY --from=build /dist/ /tmp/dist/
RUN pip install --no-cache-dir /tmp/dist/*.whl && rm -rf /tmp/dist \
    && useradd --create-home --uid 10001 wafmap
COPY --chmod=755 docker/entrypoint.sh /usr/local/bin/wafmap-entrypoint
# Reports written with --html or --json land here: mount a folder on it to keep them.
WORKDIR /work
USER wafmap
EXPOSE 8000
# docker stop sends Ctrl+C, which wafmap handles; Python as the first process ignores SIGTERM.
STOPSIGNAL SIGINT
ENTRYPOINT ["wafmap-entrypoint"]
CMD ["--help"]
