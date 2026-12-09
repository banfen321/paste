FROM golang:1.27-alpine AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -X main.Version=${VERSION}" -o /paste ./cmd/paste
# Mount points only; the runtime image has no shell, package manager, libc or CA bundle (the app makes no outbound calls).
RUN mkdir -p /rootfs/data /rootfs/tmp && chown 1000:1000 /rootfs/data && chmod 1777 /rootfs/tmp

FROM scratch
COPY --from=build /rootfs/ /
COPY --from=build /paste /usr/local/bin/paste
USER 1000:1000
ENV PASTE_DATA_DIR=/data PASTE_LISTEN=:8080
EXPOSE 8080
ENTRYPOINT ["paste"]
CMD ["serve"]
