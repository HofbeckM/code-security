# Airflow and scanner dependencies live in separate locked environments.
FROM apache/airflow:3.4.0-python3.12@sha256:818f94affc5bd7ce0be0cc04f2ace09aa8382e65190a73a08881229ff32700cb
USER root
COPY deployment/certs/ /usr/local/share/ca-certificates/
RUN update-ca-certificates \
    && apt-get update \
    && apt-get install -y --no-install-recommends git gzip libatomic1 \
    && rm -rf /var/lib/apt/lists/*
ENV NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
ARG RUNTIME_UID=1000
RUN getent passwd "${RUNTIME_UID}" || useradd --uid "${RUNTIME_UID}" --gid 0 --home-dir /opt/airflow worker
RUN mkdir -p /workspace /opt/airflow/logs \
    && chown -R airflow:root /workspace /opt/airflow/logs \
    && chmod 2775 /workspace /opt/airflow/logs
# Node/npm are used only by the optional unused-dependency scanner.
ARG NODE_VERSION=26.14.0
ARG NODE_SHA256=a7fa9204c3f21869de0e3e6658ad8fbd119ade99de373d5791c3b72a7f34341c
RUN python -c "import urllib.request; urllib.request.urlretrieve('https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.gz', '/tmp/node.tar.gz')" \
    && echo "${NODE_SHA256}  /tmp/node.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/node.tar.gz -C /usr/local --strip-components=1 --no-same-owner \
    && rm /tmp/node.tar.gz \
    && node --version \
    && npm install -g depcheck@1.4.7 \
    && npm cache clean --force
USER airflow
COPY --chown=airflow:root deployment/airflow/requirements.txt /tmp/airflow-requirements.lock
ARG UV_VERSION=0.13.10
RUN pip install --no-cache-dir "uv==${UV_VERSION}" \
    && uv venv --python "$(command -v python)" /opt/airflow/venv \
    && uv pip sync --python /opt/airflow/venv/bin/python --require-hashes /tmp/airflow-requirements.lock \
    && uv pip check --python /opt/airflow/venv/bin/python
WORKDIR /workspace
COPY --chown=airflow:root pyproject.toml uv.lock /workspace/
ENV UV_PROJECT_ENVIRONMENT=/workspace/.venv UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy UV_SYSTEM_CERTS=1
RUN uv sync --frozen --no-dev --extra scanners --python "$(command -v python)"
COPY scripts/ /workspace/scripts/
COPY utils/ /workspace/utils/
COPY deployment/airflow/dags.py /opt/airflow/dags/codeanalytics.py
COPY deployment/airflow/bootstrap.py /opt/airflow/bootstrap.py
ENV PATH=/opt/airflow/venv/bin:$PATH \
    PYTHONPATH=/workspace PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
WORKDIR /opt/airflow
