FROM python:3.11-slim

RUN useradd -m -u 10002 ctf
WORKDIR /app

COPY challenge/server/server.py challenge/server/jacobian.py challenge/server/curve_params.py ./

USER ctf
ENV HOST=0.0.0.0 \
    PORT=1338 \
    GROUP_ORDER=13685225533709486033138520667296978600 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
EXPOSE 1338
CMD ["python", "server.py"]
