FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 ITCENTERAL_DATA=/data ITCENTERAL_HOST=0.0.0.0 ITCENTERAL_PORT=8787
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/* \
 && useradd -r -m -u 10001 itcenteral && mkdir /data && chown itcenteral /data
WORKDIR /opt/itcenteral
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt
COPY backend backend
COPY frontend frontend
COPY plugins plugins
USER itcenteral
VOLUME /data
EXPOSE 8787
# Put a TLS-terminating reverse proxy (Caddy, nginx, Traefik) in front of this port.
CMD ["python", "backend/run.py"]
