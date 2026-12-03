FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /attendance-api ./cmd/api

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && adduser -D -H app
WORKDIR /app
COPY --from=build /attendance-api /usr/local/bin/attendance-api
COPY migrations ./migrations
USER app
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/attendance-api"]
