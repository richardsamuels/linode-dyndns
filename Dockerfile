FROM golang:1.27.5-alpine AS builder

WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./
RUN go test ./... && go build -trimpath -ldflags="-s -w" -o /linode-dyndns .

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=builder /linode-dyndns /linode-dyndns
EXPOSE 8080
ENTRYPOINT ["/linode-dyndns"]
