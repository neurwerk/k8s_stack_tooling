FROM ghcr.io/astral-sh/uv:0.8.17@sha256:db99140470350437166de1fc646323ecb59e4d99d7857d0baf429a7b4a9523f3 AS uv
FROM kserve/huggingfaceserver@sha256:c264e9eb1c9c57cbfe0b9d869dfb4713727d745999be43248eb24301a91701d0
USER root
WORKDIR /opt/ner-gliner
COPY requirements.txt .
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv uv pip install --python /prod_venv/bin/python3 --no-deps --require-hashes -r requirements.txt
RUN python3 -c "from gliner import GLiNER; import torch, uvicorn"
COPY app.py .
USER 1000
ENV HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1 GLINER_DEVICE=cpu
ENTRYPOINT ["python3", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
