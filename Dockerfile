FROM node:26.15.1-bookworm@sha256:46b1474ea201f33d5e7e48161021d9951de265d886ec0e638ebfb430ac3e84be AS build-ui
WORKDIR /build

COPY ui/package.json ./ui/package-lock.json ./
RUN \
  --mount=type=cache,target=/root/.npm \
  npm ci

COPY ./ui/ ./
RUN npm run build

FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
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
