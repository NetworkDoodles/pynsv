# pynsv serve in a container. Build it from the top of the repository:
#   docker build -f server/Dockerfile -t pynsv .
ARG PYTHON=3.12-slim
FROM python:${PYTHON} AS build
RUN pip install --no-cache-dir --disable-pip-version-check uv==0.9.*
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
# The versions the tests ran with, checked against their hashes
RUN UV_PROJECT_ENVIRONMENT=/opt/pynsv UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy \
    uv sync --frozen --no-dev --no-editable --extra server

FROM python:${PYTHON}
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --user-group --home-dir /opt/pynsv --no-create-home --shell /usr/sbin/nologin pynsv \
    && install -d -o pynsv -g pynsv -m 0700 /etc/pynsv /var/lib/pynsv
COPY --from=build /opt/pynsv /opt/pynsv
ENV PATH=/opt/pynsv/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PYNSV_VAULT=/var/lib/pynsv/vault.json PYNSV_VAULT_KEY_FILE=/etc/pynsv/vault.key
USER 10001:10001
WORKDIR /var/lib/pynsv
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD \
    ["python", "-c", "import socket; socket.create_connection(('127.0.0.1', 8443), 3).close()"]
ENTRYPOINT ["pynsv"]
CMD ["serve", "/etc/pynsv/server.yaml"]
