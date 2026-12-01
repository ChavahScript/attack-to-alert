# One image for every container of the lab that is not the database (SPEC 4.1). Local only: it has
# no registry name. The build name is a file, so that no environment variable can change it; without
# the argument the file is empty and the boot interlock refuses.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build
WORKDIR /app
RUN printf '%s\n' \
      'uv==0.13.8 --hash=sha256:0b3e8b1a4f5e405e31e2ff33de8af4744831e9f7338539671efbd8c3c94e791d --hash=sha256:e18a57b8b352eb7c8feb317b9f6f533c8f0ad9673fd6cf34bbe3cf1a9f6a8984 --hash=sha256:5337c30bb893b4f9ce0ceb921ba2da0d13f649da644f40ad3bef84083bef0203' \
      > /tmp/uv.txt \
    && pip install --no-cache-dir --require-hashes --only-binary :all: -r /tmp/uv.txt
COPY pyproject.toml uv.lock ./
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 UV_PYTHON_DOWNLOADS=never
RUN uv sync --locked --no-dev --no-managed-python --python /usr/local/bin/python3

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ARG A2A_BUILD=
LABEL a2a.project=a2a a2a.build=$A2A_BUILD
RUN useradd --uid 10001 --create-home app && mkdir -p /app/lab/run
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY . /app/
RUN printf '%s' "$A2A_BUILD" > /app/BUILD
ENV PATH=/app/.venv/bin:$PATH PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER app
ENTRYPOINT ["python", "-m", "payables.boot"]
