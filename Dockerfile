FROM node:22-bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends python3 git ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
RUN corepack enable && python3 prepare.py --without-backend

FROM nginx:stable-alpine AS edge
COPY --from=build /app/edge-dist /usr/share/nginx/html

FROM python:3.11-slim-bookworm AS app
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates libstdc++6 fontconfig fonts-noto-cjk graphviz \
    && fc-cache -f \
    && rm -rf /var/lib/apt/lists/*
# The managed shell searches /usr/bin but not /usr/local/bin.
RUN ln -s /usr/local/bin/python3 /usr/bin/python3 \
    && python -m pip install --no-cache-dir --only-binary=:all: Pillow==13.0.0 openpyxl==3.1.5
COPY --from=build /usr/local/bin/node /usr/local/bin/node
WORKDIR /app
COPY --from=build /app /app
RUN pip install --no-cache-dir ./backend && python packaging/distribution/install_dependencies.py
RUN useradd --uid 10001 --create-home staffdeck && mkdir /data && chown staffdeck:staffdeck /data
# Workspace commands run without HOME. Keep font caches out of task artifacts.
RUN printf '%s\n' '<fontconfig><cachedir>/home/staffdeck/.cache/fontconfig</cachedir></fontconfig>' \
    > /etc/fonts/conf.d/99-staffdeck-cache.conf
USER staffdeck
RUN env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 \
    python3 packaging/distribution/check_docker_rendering.py
ENV STAFFDECK_DISTRIBUTION_MANIFEST=/app/distribution/manifest.json STAFFDECK_INSTALL_ROOT=/app
ENV ULTRARAG_DATA_DIR=/data ULTRARAG_HOST=0.0.0.0 ULTRARAG_PORT=5173 STAFFDECK_HEADLESS=true
VOLUME ["/data"]
EXPOSE 5173
CMD ["python", "launch.py"]
