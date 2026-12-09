# Build stage
FROM golang:1.27 AS builder
WORKDIR /workspace
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /manager ./examples/operator

# Runtime stage
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /manager /manager
USER nonroot:nonroot
ENTRYPOINT ["/manager"]
