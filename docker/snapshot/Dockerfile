# Generic Gigahorse image (Docker/Podman), built from a source snapshot of any commit.
#
# The build context is expected to be a clean checkout of the repository (including the
# souffle-addon submodule) at the desired revision, e.g. as prepared by
# bin/build_docker_at_commit. This Dockerfile is deliberately independent of the commit
# being built so it can be reused across the project history.
#
# Build arguments:
#   BASE_IMAGE        Image providing Souffle (+ z3, boost, ...). Use the souffle23 deps
#                     image for commits that predate the move to Souffle 2.4.
#   UV_IMAGE          Image the uv binaries are copied from.
#   PYTHON_VERSION    Managed CPython used when the snapshot has no uv.lock.
#   GIGAHORSE_COMMIT  Full commit hash of the snapshot (recorded as an image label).
#   GIGAHORSE_REF     Human-readable ref the commit was resolved from (label only).

ARG BASE_IMAGE=ghcr.io/nevillegrech/gigahorse-toolchain-deps-souffle24:latest
ARG UV_IMAGE=ghcr.io/astral-sh/uv:latest

FROM ${UV_IMAGE} AS uv

FROM ${BASE_IMAGE}

ARG PYTHON_VERSION=3.13
ARG GIGAHORSE_COMMIT=unknown
ARG GIGAHORSE_REF=unknown

LABEL org.opencontainers.image.source="https://github.com/nevillegrech/gigahorse-toolchain" \
      org.opencontainers.image.revision="${GIGAHORSE_COMMIT}" \
      org.opencontainers.image.ref.name="${GIGAHORSE_REF}"

USER root

ENV DEBIAN_FRONTEND=noninteractive \
    GIGAHORSE_COMMIT=${GIGAHORSE_COMMIT}

RUN groupadd -r gigahorse && useradd -ms /bin/bash -g gigahorse gigahorse

ENV UV_PYTHON_INSTALL_DIR=/opt/uv/python \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_LINK_MODE=copy
COPY --from=uv /uv /uvx /usr/local/bin/

WORKDIR /opt/gigahorse/gigahorse-toolchain
COPY . .

# Commits with a uv.lock get their locked environment. Older commits get a plain venv on
# the requested managed Python, so the PATH setup below works the same either way.
RUN if [ -f uv.lock ]; then \
        uv sync --frozen --no-dev; \
    else \
        uv python install "${PYTHON_VERSION}" && uv venv --python "${PYTHON_VERSION}" .venv; \
    fi \
    && chmod -R a+rX /opt/uv

ENV PATH="/opt/gigahorse/gigahorse-toolchain/.venv/bin:${PATH}"

RUN test -f souffle-addon/Makefile \
    || { echo "souffle-addon submodule missing from build context" >&2; exit 1; }

RUN chown -R gigahorse:gigahorse /opt/gigahorse && chmod -R o+rwx /opt/gigahorse

USER gigahorse

# Souffle-addon bare-minimum make
RUN cd souffle-addon && make libsoufflenum.so

ENTRYPOINT ["/opt/gigahorse/gigahorse-toolchain/gigahorse.py"]
CMD ["-h"]
