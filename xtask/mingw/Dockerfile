# The image of `cargo xtask mingw`: Rust's official image, at the release
# that rust-toolchain.toml names, with MinGW-w64, which links the crate's
# tests for Windows, so that every function the crate takes from the
# system's libraries is found.
FROM rust:1.100.1@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 \
    && rm -rf /var/lib/apt/lists/*
RUN rustup component add clippy rustfmt \
    && rustup target add x86_64-pc-windows-gnu
