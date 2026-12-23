# The Spark image of the lakehouse plus JupyterLab. For the demo only; jobs do not need it.
FROM otel-lakehouse/spark:dev
USER root
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: --timeout 120 --retries 10 \
      -r /tmp/requirements.txt && rm /tmp/requirements.txt
USER 185
