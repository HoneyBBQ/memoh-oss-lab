# syntax=docker/dockerfile:1.7

FROM golang:1.27.4-alpine AS builder

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown

WORKDIR /src

ENV CGO_ENABLED=0 \
    GOWORK=off

COPY go.mod go.sum ./
RUN go mod download

COPY bootstrap ./bootstrap
COPY cmd/memoh-oss ./cmd/memoh-oss
COPY db ./db
COPY domains ./domains
COPY api/gen ./api/gen
COPY kernel ./kernel

RUN go build -trimpath \
    -ldflags="-s -w -X github.com/felinics/memoh/v2/kernel/buildinfo.Version=${VERSION} -X github.com/felinics/memoh/v2/kernel/buildinfo.Commit=${COMMIT} -X github.com/felinics/memoh/v2/kernel/buildinfo.BuildTime=${BUILD_TIME}" \
    -o /out/memoh-oss ./cmd/memoh-oss

FROM gcr.io/distroless/static-debian13:nonroot AS runtime

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown

LABEL org.opencontainers.image.title="memoh-oss" \
      org.opencontainers.image.description="Memoh open-source all-in-one server and background worker" \
      org.opencontainers.image.source="https://github.com/felinics/memoh" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_TIME}"

COPY --from=builder /out/memoh-oss /usr/local/bin/memoh-oss

EXPOSE 18080 18081 19090

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/memoh-oss"]
