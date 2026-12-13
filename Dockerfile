# bunker with PostgreSQL client tools 14-17 and, on amd64, the MySQL 8.4 and MongoDB tools,
# for `executor.type: local` in a container.
# Build: make docker            (or: docker build --build-arg VERSION=0.1.0 -t bunker .)
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/YOUR_ORG/bunker/internal/cli.Version=${VERSION}" \
    -o /out/bunker ./cmd/bunker

FROM debian:bookworm-slim
COPY scripts/install-pg-client.sh scripts/install-db-client.sh /tmp/
# bunker picks the lowest installed major that is >= the server's.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && for v in 14 15 16 17; do bash /tmp/install-pg-client.sh "$v" || exit 1; done \
 && if [ "$(dpkg --print-architecture)" = amd64 ]; then \
      bash /tmp/install-db-client.sh mysql && bash /tmp/install-db-client.sh mongodb \
      && apt-get purge -y --auto-remove curl gnupg; \
    else echo "MySQL and MongoDB publish no Debian packages for this CPU: PostgreSQL tools only"; fi \
 && rm -rf /tmp/install-*-client.sh /var/lib/apt/lists/* \
 && useradd --uid 10001 --user-group --create-home bunker
COPY --from=build /out/bunker /usr/local/bin/bunker
USER 10001:10001
WORKDIR /home/bunker
# Fail the build, not the 2 a.m. backup, if a tool is missing.
RUN for v in 14 15 16 17; do for t in pg_dump pg_restore psql; do \
      /usr/lib/postgresql/$v/bin/$t --version || exit 1; done; done \
 && if [ "$(dpkg --print-architecture)" = amd64 ]; then \
      for t in mysql mysqldump mongodump mongorestore mongosh; do $t --version || exit 1; done; fi \
 && bunker --version
# Exec form: bunker is PID 1 and receives SIGTERM itself.
ENTRYPOINT ["bunker"]
CMD ["--help"]
