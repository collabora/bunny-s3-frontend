FROM rust:1-slim-trixie AS build
ARG DEBIAN_FRONTEND=noninteractive

ADD . /app
WORKDIR /app
RUN cargo build --release

FROM debian:trixie-slim
ARG DEBIAN_FRONTEND=noninteractive

COPY --from=build /app/target/release/bunny-s3-frontend /usr/local/bin

EXPOSE 3000/tcp
ENTRYPOINT [ "/usr/local/bin/bunny-s3-frontend" ]

