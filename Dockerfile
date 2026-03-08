FROM golang:1.24-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN go test -v ./...
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /linode-dyndns .

FROM alpine:3.23.3

RUN apk add --no-cache ca-certificates

RUN adduser -D -H appuser
USER appuser

COPY --from=builder /linode-dyndns /linode-dyndns

EXPOSE 8080

ENTRYPOINT ["/linode-dyndns"]
