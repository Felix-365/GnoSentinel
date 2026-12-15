FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY . .
RUN mkdir -p /out && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/gnosentinel-server ./cmd/ironclad-server

FROM alpine:3.22

RUN apk add --no-cache ca-certificates \
    && addgroup -S app \
    && adduser -S -G app app

WORKDIR /app
COPY --from=builder /out/gnosentinel-server /app/gnosentinel-server
COPY web/ /app/web/

ENV PORT=8080
EXPOSE 8080
USER app

CMD ["/app/gnosentinel-server", "-web", "/app/web", "-rpc", "https://rpc.onyx.testnets.gno.land:443", "-realm", "gno.land/r/g1zt8w45ecxhlsdse7hd5gwr6xzcaxy9zsej6hl2/ironclad"]
