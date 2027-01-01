# syntax=docker/dockerfile:1

# The virtualenv is built from uv.lock in a disposable stage and copied to the
# runtime at the same path, because its scripts name the interpreter by absolute
# path. Both stages use the same base image, so that interpreter exists in both.
# The image is pinned by digest; Dependabot proposes the refreshes.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS build

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    UV_PYTHON_DOWNLOADS=never

RUN python -m pip install --no-cache-dir --disable-pip-version-check uv==0.13.7

WORKDIR /src
# Dependencies first: this layer changes only when the manifest or the lock does.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --extra server --no-install-project
COPY README.md LICENSE ./
COPY privilege_broker ./privilege_broker
# Not editable: the runtime stage has no source tree.
RUN uv sync --frozen --no-dev --extra server --no-editable

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TMPDIR=/tmp

# The approval service signs SSH certificates by running ssh-keygen, so the
# executable is a runtime dependency, not a host-side one.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10001 broker \
 && useradd --system --uid 10001 --gid broker --no-create-home \
      --home-dir /nonexistent --shell /usr/sbin/nologin broker

COPY --from=build /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH"

USER 10001:10001
# One setting moves the port of the service, of the healthcheck and of
# "privilege-broker-state ready". uvicorn reads it because ENTRYPOINT has no --port.
ENV UVICORN_PORT=8940
EXPOSE 8940

# A TCP probe keeps the healthcheck independent of the HTTP route table.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import os, socket; socket.create_connection(('127.0.0.1', int(os.environ['UVICORN_PORT'])), 3).close()"]

# The service factory reads its configuration from the environment. Binding
# loopback is deliberate: the container runs with host networking behind the
# host's TLS-terminating proxy, exactly as the unit it replaces did.
# --no-proxy-headers keeps the real loopback peer address: the mTLS extractor
# requires the connecting frontend to be loopback and rewrites would break it.
# Run through server_command so SIGTERM exits 0 without uvicorn's self-SIGTERM,
# which AppArmor denies under containers-default//&crun with no-new-privileges.
ENTRYPOINT ["python", "-m", "privilege_broker.pve.server_command", "privilege_broker.pve.service:create_broker_app_from_env", "--factory", "--host", "127.0.0.1", "--http", "h11", "--no-proxy-headers"]
