FROM debian:trixie-slim AS build

ARG TLS=0

RUN apt-get update && apt-get install -y --no-install-recommends \
    g++ \
    make \
    pkg-config \
    ca-certificates \
    && if [ "$TLS" = "1" ]; then apt-get install -y --no-install-recommends libssl-dev; fi \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Makefile ./
COPY include ./include
COPY src ./src
COPY bench ./bench

RUN make -j"$(nproc)" CXX=g++ TLS="$TLS" build/blockhead

FROM debian:trixie-slim

ARG TLS=0

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && if [ "$TLS" = "1" ]; then apt-get install -y --no-install-recommends libssl3; fi \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /src/build/blockhead /usr/local/bin/blockhead

EXPOSE 53/udp 53/tcp 853/tcp

ENTRYPOINT ["/usr/local/bin/blockhead"]
CMD ["serve", "--config", "/etc/blockhead/blockhead.conf"]
