FROM golang:1.27-alpine3.25 AS build

WORKDIR /src

COPY go.mod ./
COPY *.go ./

RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/4via6-dns .

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/4via6-dns /usr/local/bin/4via6-dns

USER 65534:65534
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["/usr/local/bin/4via6-dns"]
