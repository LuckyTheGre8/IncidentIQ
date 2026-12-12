# syntax=docker/dockerfile:1.7

FROM golang:1.27.4-alpine3.21 AS builder
WORKDIR /src

COPY backend/go.mod backend/go.sum ./
RUN go mod download

COPY backend/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/incidentiq-api ./cmd/api && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/incidentiq-worker ./cmd/worker && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/incidentiq-migrate ./cmd/migrate

FROM alpine:3.21.3 AS runtime
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -g 65532 -S incidentiq && \
    adduser -u 65532 -S -G incidentiq -H incidentiq

COPY --from=builder /out/incidentiq-api /usr/local/bin/incidentiq-api
COPY --from=builder /out/incidentiq-worker /usr/local/bin/incidentiq-worker
COPY --from=builder /out/incidentiq-migrate /usr/local/bin/incidentiq-migrate

USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/incidentiq-api"]
