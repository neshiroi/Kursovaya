FROM ubuntu:24.04 AS build

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential cmake qt6-base-dev libssl-dev libzxing-dev libqrencode-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt KeyForge.desktop.in ./
COPY include/ include/
COPY src/ src/
COPY database/ database/
COPY resources/ resources/
RUN cmake -S . -B /build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /build --target keyforge_commission --parallel 4

FROM ubuntu:24.04

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    postgresql-common \
    && echo 'create_main_cluster = false' >> /etc/postgresql-common/createcluster.conf \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    postgresql-16 postgresql-client-16 libqt6widgets6t64 libqt6concurrent6t64 \
    libqt6dbus6t64 libqt6sql6-psql libqt6svg6 qt6-wayland qt6-translations-l10n \
    libzxing3 libqrencode4 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

ARG KEYFORGE_UID=1000
RUN usermod -u "${KEYFORGE_UID}" ubuntu \
    && install -d -m 0700 -o ubuntu -g ubuntu /data /run/keyforge

COPY --from=build /build/keyforge_commission /usr/local/bin/keyforge
ENV LANG=C.UTF-8 HOME=/home/ubuntu XDG_DATA_HOME=/data XDG_RUNTIME_DIR=/run/keyforge
USER ubuntu
WORKDIR /home/ubuntu
ENTRYPOINT ["/usr/local/bin/keyforge"]
