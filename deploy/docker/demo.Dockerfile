# syntax=docker/dockerfile:1.7

FROM golang:1.27.4-alpine3.21 AS builder
WORKDIR /src

COPY demo/go.mod demo/go.sum ./
RUN go mod download

COPY demo/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/checkout-api ./services/checkout-api && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/orders-service ./services/orders-service && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/demo-loadgen ./loadgen && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/demo-scenarios ./scenarios

FROM alpine:3.21.3 AS runtime
RUN apk add --no-cache ca-certificates && \
    addgroup -g 65532 -S incidentiq && \
    adduser -u 65532 -S -G incidentiq -H incidentiq

COPY --from=builder /out/checkout-api /usr/local/bin/checkout-api
COPY --from=builder /out/orders-service /usr/local/bin/orders-service
COPY --from=builder /out/demo-loadgen /usr/local/bin/demo-loadgen
COPY --from=builder /out/demo-scenarios /usr/local/bin/demo-scenarios

USER 65532:65532
EXPOSE 8090 8091
ENTRYPOINT ["/usr/local/bin/checkout-api"]
