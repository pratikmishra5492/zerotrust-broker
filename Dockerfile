# NOTE: for submission, base this on the sandbox's Dockerfile.broker reference.
FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir pyyaml==6.0.2
COPY broker/ broker/
COPY policies/ policies/
ENV BROKER_PORT=8080 \
    BROKER_POLICY_PATH=/app/policies/default.yaml \
    BROKER_AUDIT_PATH=/data/audit.jsonl
RUN mkdir -p /data
EXPOSE 8080
CMD ["python", "-m", "broker.server"]
