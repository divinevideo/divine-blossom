# ABOUTME: Dockerfile for GPU video transcoding Cloud Run service
# ABOUTME: NVIDIA CUDA base with FFmpeg NVENC for hardware-accelerated HLS encoding

# Build stage - use Rust image for compilation
FROM rust:1.83-slim-bookworm AS builder

WORKDIR /app

# Install build dependencies
RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*

# The build context is prepared by prepare-build-context.sh.
# The service manifest resolves its shared dependency at ../blossom-core.
COPY blossom-core /blossom-core

# Copy manifests
COPY Cargo.toml Cargo.lock* ./

# Create dummy source to cache dependencies
RUN mkdir src && echo "fn main() {}" > src/main.rs
RUN cargo build --release --locked
RUN rm -rf src

# Copy actual source
COPY src ./src

# Build for release (touch to force rebuild)
RUN touch src/main.rs && cargo build --release --locked

# C2PA reader for the camera-proof check. Built from source on an older Debian,
# so that it does not ask for a newer glibc than the runtime image has. Keep the
# version equal to the one in cloud-functions/process-blob/Dockerfile and CI.
# The full image already has the C tools that the build needs.
FROM rust:1.88-bullseye AS c2patool
RUN cargo install c2patool --version 0.26.53 --locked --root /c2patool

# Runtime stage - NVIDIA CUDA with FFmpeg
# Use the official NVIDIA L4-compatible CUDA runtime image
FROM nvidia/cuda:12.2.2-runtime-ubuntu22.04

WORKDIR /app

# Install FFmpeg with NVENC support and other runtime dependencies
RUN apt-get update && apt-get install -y \
    ca-certificates \
    ffmpeg \
    && rm -rf /var/lib/apt/lists/*

# Copy binary from builder
COPY --from=builder /app/target/release/divine-transcoder /app/divine-transcoder

# Running it here fails the build when the reader cannot start in this image.
COPY --from=c2patool /c2patool/bin/c2patool /usr/local/bin/c2patool
RUN c2patool --version

ENV PORT=8080
# Enable CUDA device visibility
ENV NVIDIA_VISIBLE_DEVICES=all
ENV NVIDIA_DRIVER_CAPABILITIES=compute,video,utility

CMD ["/app/divine-transcoder"]
