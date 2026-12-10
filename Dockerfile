FROM node:26.14.0-bookworm@sha256:9f86aa4ebc43c4d83c6c53ed61ec5b969a5204c6c59af9ff36a1d566b9b6218f AS build-ui
WORKDIR /build

COPY ui/package.json ./ui/package-lock.json ./
RUN \
  --mount=type=cache,target=/root/.npm \
  npm ci

COPY ./ui/ ./
RUN npm run build

FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
ARG POMERIUM_OFFICIAL_BUILD=0
ARG POMERIUM_COMMUNITY_EDITION_LICENSE_ACCEPTED=0
ENV POMERIUM_OFFICIAL_BUILD=${POMERIUM_OFFICIAL_BUILD}
ENV POMERIUM_COMMUNITY_EDITION_LICENSE_ACCEPTED=${POMERIUM_COMMUNITY_EDITION_LICENSE_ACCEPTED}
ENV DOCKER_BUILD=1
WORKDIR /go/src/github.com/pomerium/pomerium

COPY . .
COPY --from=build-ui /build/dist ./ui/dist

# build
RUN \
  --mount=type=cache,target=/go/pkg/mod \
  --mount=type=cache,target=/root/.cache/go-build \
  make build-go
RUN touch /config.yaml
RUN if [ "${POMERIUM_OFFICIAL_BUILD}" = "1" ]; then \
      cp licenses/POMERIUM-COMMUNITY-LICENSE-1.0.txt /LICENSE; \
    else \
      cp LICENSE /LICENSE; \
    fi

FROM gcr.io/distroless/base-nossl-debian13:debug@sha256:d0b92a0ed3f5cd6430fbf5405097b6973a043af058a30ff18461d8977022d14d
ENV AUTOCERT_DIR=/data/autocert
WORKDIR /pomerium
COPY --from=build /go/src/github.com/pomerium/pomerium/bin/* /bin/
COPY --from=build /LICENSE /pomerium/LICENSE
COPY --from=build /config.yaml /pomerium/config.yaml
ENTRYPOINT [ "/bin/pomerium" ]
CMD ["--config","/pomerium/config.yaml"]
