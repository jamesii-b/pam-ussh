FROM golang:1.20

# Install build dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    libpam0g-dev \
    make \
    tree \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app