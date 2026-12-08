ARG PYTHON_IMAGE=registry.access.redhat.com/ubi10/ubi-minimal@sha256:d878ee3be25356c51a51cbd88de279a541de4ca75e4549d1e8cb22a63f7db23c
FROM ${PYTHON_IMAGE} AS builder
USER 0
COPY --from=ghcr.io/astral-sh/uv:0.11.17@sha256:03bdc89bb9798628846e60c3a9ad19006c8c3c724ccd2985a33145c039a0577b /uv /usr/local/bin/uv
ENV UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy UV_PYTHON=/usr/bin/python3.12
WORKDIR /app
RUN microdnf install -y gcc python3-devel libpq-devel && microdnf clean all
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv uv sync --locked --no-dev --no-editable

FROM registry.access.redhat.com/ubi10/ubi-micro@sha256:2ad0f98cb13160c4773c945ef93f88b25831c7f27cd3780d72a7e78b210ea72b AS micro
FROM ${PYTHON_IMAGE} AS runtime-root
USER 0
COPY --from=micro / /runtime/
# Install and update RPMs in the micro root, retaining its RPM database for vulnerability scanners.
RUN set -- --installroot=/runtime --releasever=10 --noplugins \
      --config=/etc/dnf/dnf.conf --setopt=cachedir=/var/cache/dnf \
      --setopt=reposdir=/etc/yum.repos.d --setopt=varsdir=/etc/dnf/vars \
      --setopt=install_weak_deps=0 --setopt=tsflags=nodocs; \
    microdnf "$@" install -y bash ca-certificates python3 libpq iputils \
    && microdnf "$@" update -y \
    && microdnf "$@" clean all

FROM scratch
COPY --from=runtime-root /runtime/ /
WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY --chmod=755 docker-entrypoint.sh /app/
ENV PATH="/app/.venv/bin:${PATH}"
LABEL org.opencontainers.image.source="https://github.com/zoe-tek/pg-airman-mcp" \
      org.opencontainers.image.licenses="MIT"
USER 1001:0
EXPOSE 8000
ENTRYPOINT ["/app/docker-entrypoint.sh", "pg-airman-mcp"]
CMD []
