FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /nac ./cmd/nac

FROM alpine:3
RUN adduser -D -u 10001 nac
COPY --from=build /nac /usr/local/bin/nac
USER nac
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=40s --start-interval=1s CMD ["nac", "healthcheck"]
ENTRYPOINT ["nac"]
CMD ["serve"]
