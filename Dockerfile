FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/mongoauth ./cmd/mongoauth

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mongoauth /usr/local/bin/mongoauth
COPY LICENSE NOTICE /usr/share/doc/mongoauth/
USER 65532:65532
EXPOSE 8443 8080
ENTRYPOINT ["mongoauth"]
