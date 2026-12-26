FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /nac ./cmd/nac

# Узел RADIUS: FreeRADIUS и агент, который им управляет.
FROM freeradius/freeradius-server:3.2.10-alpine AS node
# Исправления безопасности выходят в Alpine раньше, чем обновляется сам образ.
RUN apk upgrade --no-cache
RUN adduser -D -u 10001 nac && install -d -o nac -g nac -m 700 /var/lib/nac-node /run/nac-node /run/nac-token
COPY --from=build /nac /usr/local/bin/nac
USER nac
EXPOSE 1812/udp 1813/udp
HEALTHCHECK --interval=10s --timeout=5s --start-period=40s --start-interval=1s CMD ["nac", "node-healthcheck"]
ENTRYPOINT ["nac"]
CMD ["node"]

FROM alpine:3 AS server
RUN apk upgrade --no-cache
RUN adduser -D -u 10001 nac && install -d -o nac -g nac -m 700 /run/nac-token
COPY --from=build /nac /usr/local/bin/nac
USER nac
EXPOSE 8080 8443
# Обновление базы с долгой историей может идти несколько минут.
HEALTHCHECK --interval=10s --timeout=5s --start-period=30m --start-interval=1s CMD ["nac", "healthcheck"]
ENTRYPOINT ["nac"]
CMD ["serve"]
