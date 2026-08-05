FROM golang:1.25

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

RUN go install github.com/go-delve/delve/cmd/dlv@latest
RUN go install github.com/air-verse/air@v1.67.1

CMD ["air", "-c", ".air.toml"]
