# syntax=docker/dockerfile:1
# Spark 4.0.1 + Iceberg 1.12.0 + S3A for the lakehouse jobs. Code and dataset files are mounted
# (compose.yaml), so a code change needs no rebuild.
FROM apache/spark:4.0.1-scala2.13-java17-python3-ubuntu@sha256:acfe7e06e95dd13aa32ee03c464766900d52fba15f58e421f8e1213ec041bb94

# hadoop-aws matches the Hadoop 3.4.1 client in Spark 4.0.1; 2.24.6 is the SDK version in the
# hadoop-project 3.4.1 pom. Every jar was compared with Maven Central's published checksum
# (sha256 for Iceberg, sha1 for the other two) before its sha256 was pinned here.
ADD --chmod=644 --checksum=sha256:3f50e93e8ed322ae0da0e380f1b6c27116404329c62e55f0586697b1b8378306 \
    https://repo1.maven.org/maven2/org/apache/iceberg/iceberg-spark-runtime-4.0_2.13/1.12.0/iceberg-spark-runtime-4.0_2.13-1.12.0.jar /opt/spark/jars/
ADD --chmod=644 --checksum=sha256:01334a07e179cae2b7e251f24857f11e3759108c9d6a79dcbe362a4295227da2 \
    https://repo1.maven.org/maven2/org/apache/hadoop/hadoop-aws/3.4.1/hadoop-aws-3.4.1.jar /opt/spark/jars/
ADD --chmod=644 --checksum=sha256:890bf9f2a80488f7a8aa8277d64d13a9ea3a3cdff8607ef3b63a878d8b467b41 \
    https://repo1.maven.org/maven2/software/amazon/awssdk/bundle/2.24.6/bundle-2.24.6.jar /opt/spark/jars/

USER root
COPY spark/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-deps --require-hashes --only-binary=:all: --timeout 120 --retries 10 \
      -r /tmp/requirements.txt && rm /tmp/requirements.txt

ENV PYTHONPATH=/app:/opt/spark/python:/opt/spark/python/lib/py4j-0.10.9.9-src.zip \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TZ=UTC
WORKDIR /app
USER 185
ENTRYPOINT ["python3"]
