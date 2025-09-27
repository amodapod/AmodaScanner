# Build stage
FROM golang:1.21-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git gcc musl-dev

# Install Go tools
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    && go install -v github.com/owasp-amass/amass/v3/...@master \
    && go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest \
    && go install -v github.com/lc/gau/v2/cmd/gau@latest \
    && go install -v github.com/tomnomnom/waybackurls@latest \
    && go install -v github.com/ffuf/ffuf/v2@latest \
    && go install -v github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest \
    && go install -v github.com/hahwul/dalfox/v2@latest \
    && go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Final stage
FROM alpine:3.18

# Install runtime dependencies
RUN apk add --no-cache \
    jq \
    parallel \
    nmap \
    nmap-scripts \
    python3 \
    py3-pip \
    git \
    bind-tools \
    libc6-compat \
    && pip3 install --no-cache-dir sqlmap

# Copy Go binaries from builder
COPY --from=builder /go/bin/* /usr/local/bin/

# Create non-root user
RUN adduser -D -u 1000 amoda \
    && mkdir -p /home/amoda/scans \
    && chown -R amoda:amoda /home/amoda/scans

# Install nuclei templates
USER amoda
RUN nuclei -update-templates

# Create app directory
WORKDIR /app

# Copy the scanner script and config
COPY --chown=amoda:amoda amoda-scanner.sh /app/
COPY --chown=amoda:amoda config.yaml /app/

# Create necessary directories in project root
RUN mkdir -p /app/payloads /app/wordlists /app/Templates/custom

# Copy payloads and templates to project root
COPY --chown=amoda:amoda payloads/ /app/payloads/
COPY --chown=amoda:amoda Templates/ /app/Templates/custom/

# Install additional Python tools
USER root
RUN pip3 install --no-cache-dir \
    requests \
    beautifulsoup4 \
    python-nmap \
    pyyaml \
    colorama

# Install jq for JSON processing if not already installed
RUN apk add --no-cache jq

# Set environment variables
ENV PATH="/app:${PATH}"
ENV NUCLEI_TEMPLATES="/app/Templates/custom"
ENV PAYLOADS_DIR="/app/payloads"
ENV WORDLISTS_DIR="/app/wordlists"
ENV IMG_PAYLOADS_DIR="/app/payloads/img-payloads"

# Switch back to non-root user
USER amoda

# Set working directory to project root
WORKDIR /app

# Verify installations
RUN nuclei -version && \
    subfinder -version && \
    naabu -version && \
    gau -version && \
    dalfox -version

# Set the entrypoint
ENTRYPOINT ["/app/amoda-scanner.sh"]
CMD ["--help"]
