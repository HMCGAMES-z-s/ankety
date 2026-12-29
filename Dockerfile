FROM golang:1.27.5-alpine AS builder
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /ankety .

FROM alpine:3.25
RUN apk add --no-cache ca-certificates
COPY --from=builder /ankety /usr/local/bin/ankety
COPY --chown=65534:65534 hmcg_secret /hmcg_secret

ENV ADDR=:8080 DATA_FILE=/data/polls.json SECRET_FILE=/hmcg_secret
EXPOSE 8080
USER 65534:65534
CMD ["ankety"]
