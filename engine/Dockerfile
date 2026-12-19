FROM python:3.13-slim
ARG CPPCHECK_VERSION=2.21.0
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake git ca-certificates \
 && git clone --depth 1 --branch ${CPPCHECK_VERSION} https://github.com/danmar/cppcheck.git /opt/cppcheck-src \
 && cmake -S /opt/cppcheck-src -B /opt/cppcheck-build -DCMAKE_BUILD_TYPE=Release -DUSE_MATCHCOMPILER=ON \
 && cmake --build /opt/cppcheck-build -j"$(nproc)" && cmake --install /opt/cppcheck-build \
 && rm -rf /opt/cppcheck-src /opt/cppcheck-build && apt-get purge -y build-essential cmake git \
 && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
WORKDIR /work
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV PYTHONUTF8=1
CMD ["bash", "reproduce.sh"]
