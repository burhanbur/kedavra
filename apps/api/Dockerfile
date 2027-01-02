FROM golang:1.26.7-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /out/kedavra-api ./cmd/api \
    && CGO_ENABLED=0 go build -trimpath -o /out/bootstrap-admin ./cmd/bootstrap-admin

FROM alpine:3.23
RUN apk add --no-cache ca-certificates \
    && mkdir -p /app/storage \
    && chown 65534:65534 /app/storage
WORKDIR /app
COPY --from=build /out/ /usr/local/bin/
USER 65534:65534
EXPOSE 8080
CMD ["kedavra-api"]
