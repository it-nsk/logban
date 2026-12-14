#!/usr/bin/env bash
set -euo pipefail

readonly site=/etc/nginx/conf.d/logban-web-https.conf
readonly env_file=/etc/default/logban-web
readonly marker='# Managed by the LogBan HTTPS setup script'
readonly discovery=/usr/local/libexec/logban/nginx-setup.py
readonly config_path=/etc/logban/config.json

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

valid_domain() {
    local domain="$1"
    local label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
    local pattern="^(${label}\.)+${label}$"
    local suffix="${domain##*.}"
    [[ ${#domain} -le 253 && "$domain" =~ $pattern && ! "$suffix" =~ ^[0-9]+$ ]]
}

suggest_domain() {
    [[ -f "$discovery" && -r "$config_path" ]] && command -v python3 >/dev/null || return 0
    python3 "$discovery" --with-logs 2>/dev/null |
        python3 -c '
import json
import os
import re
import sys

with open(sys.argv[1], encoding="utf-8") as file:
    config = json.load(file)
paths = [config.get("log_file")]
for source in (config.get("log_sources") or {}).values():
    if isinstance(source, str):
        paths.append(source)
    elif (source.get("format") or "nginx_combined").startswith("nginx_"):
        paths.extend([source.get("path"), *(source.get("paths") or [])])
configured = {os.path.realpath(path) for path in paths if path}
label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
hostname = re.compile(rf"(?:{label}\.)+{label}")
domains = json.load(sys.stdin)["domains"]
matches = [
    host for host, logs in domains.items()
    if len(host) <= 253 and hostname.fullmatch(host) and not host.rsplit(".", 1)[-1].isdigit()
    and any(os.path.realpath(log) in configured for log in logs)
]
if matches:
    print(min(matches, key=lambda host: (host.count("."), host)))
' "$config_path"
}

configure_web_https() (
    local backup="${build_dir}/web-https"
    local site_changed=0 env_changed=0 reload_attempted=0

    [[ ! -L "$site" && ! -L "$env_file" ]] || fail "HTTPS setup requires regular Nginx and LogBan configuration files"
    if [[ -e "$site" ]] && { [[ ! -f "$site" ]] || ! grep -Fxq "$marker" "$site"; }; then
        fail "Nginx configuration already exists at $site; use the manual HTTPS setup"
    fi
    [[ ! -e "$env_file" || -f "$env_file" ]] || fail "cannot update $env_file"
    mkdir "$backup"
    if [[ -f "$site" ]]; then cp -a -- "$site" "$backup/site"; fi
    if [[ -f "$env_file" ]]; then cp -a -- "$env_file" "$backup/environment"; fi

    rollback_https() {
        local status=$?
        if ((status != 0)); then
            if ((site_changed)); then
                if [[ -f "$backup/site" ]]; then cp -a -- "$backup/site" "$site"; else rm -f -- "$site"; fi
                if ((reload_attempted)); then systemctl reload nginx.service || true; fi
            fi
            if ((env_changed)); then
                if [[ -f "$backup/environment" ]]; then cp -a -- "$backup/environment" "$env_file"; else rm -f -- "$env_file"; fi
                systemctl restart logban-web.service || true
            fi
        fi
        exit "$status"
    }
    trap rollback_https EXIT

    cat > "$backup/new-site" <<EOF
$marker
server {
    listen ${web_https_port} ssl;
    server_name ${web_https_domain};
    ssl_certificate "${web_cert_dir}/fullchain.pem";
    ssl_certificate_key "${web_cert_dir}/privkey.pem";

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host \$http_host;
    }
}
EOF
    site_changed=1
    install -m 0644 "$backup/new-site" "$site"
    nginx -T > "$backup/nginx-config" 2> "$backup/nginx-status" || {
        cat "$backup/nginx-status" >&2
        fail "Nginx configuration check failed"
    }
    grep -Fxq "# configuration file ${site}:" "$backup/nginx-config" ||
        fail "Nginx does not include $site"
    if grep -Fq "conflicting server name \"${web_https_domain}\"" "$backup/nginx-status"; then
        fail "Nginx already has a conflicting virtual host for $web_https_domain"
    fi

    if [[ -f "$env_file" ]]; then
        awk '!/^[[:space:]]*LOGBAN_WEB_(LISTEN|ORIGIN)[[:space:]]*=/' "$env_file" > "$backup/new-environment"
    fi
    printf 'LOGBAN_WEB_LISTEN=127.0.0.1:8080\nLOGBAN_WEB_ORIGIN=%s\n' "$web_https_origin" >> "$backup/new-environment"
    env_changed=1
    install -m 0600 "$backup/new-environment" "$env_file"
    systemctl restart logban-web.service
    reload_attempted=1
    systemctl reload nginx.service
    if ! curl --disable --noproxy '*' --fail --silent --show-error --retry 2 --retry-connrefused \
        --connect-timeout 3 --max-time 10 --resolve "${web_https_domain}:${web_https_port}:127.0.0.1" \
        --output "$backup/login.html" "${web_https_origin}/login.html" 2> "$backup/https-status"; then
        fail "LogBan HTTPS check failed for $web_https_origin: $(tail -n 1 "$backup/https-status")"
    fi
    grep -Fq 'id="login-form"' "$backup/login.html" ||
        fail "HTTPS endpoint $web_https_origin did not return the LogBan login page"
)

if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
    echo 'Usage: sudo bash scripts/setup-web-https.sh'
    echo 'Configure an installed LogBan web panel behind Nginx. Requires a TLS certificate for the chosen domain.'
    exit 0
fi
(($# == 0)) || fail "use --help for usage"
((EUID == 0)) || fail "run this script through sudo"
[[ -t 0 ]] || fail "run this script from an interactive terminal"
command -v nginx >/dev/null && systemctl is-active --quiet nginx.service ||
    fail "start Nginx before setting up HTTPS"
systemctl is-active --quiet logban-web.service ||
    fail "install and start LogBan with --with-web first"
[[ -d /etc/nginx/conf.d ]] || fail "missing Nginx configuration directory /etc/nginx/conf.d"
default_port=17002
if [[ -f "$site" ]] && grep -Fxq "$marker" "$site"; then
    default_domain="$(awk '$1 == "server_name" {sub(/;$/, "", $2); print $2; exit}' "$site")"
    default_port="$(awk '$1 == "listen" {print $2; exit}' "$site")"
else
    default_domain="$(suggest_domain 2>/dev/null)" || default_domain=""
fi

echo 'LogBan HTTPS setup'
domain_prompt='Domain: '
if [[ -n "$default_domain" ]]; then domain_prompt="Domain [$default_domain]: "; fi
while :; do
    read -r -p "$domain_prompt" answer || exit 1
    web_https_domain="${answer:-$default_domain}"
    web_https_domain="${web_https_domain,,}"
    if valid_domain "$web_https_domain"; then break; fi
    echo 'Enter a domain name, for example logban.example.org.'
done
while :; do
    read -r -p "HTTPS port [$default_port]: " answer || exit 1
    web_https_port="${answer:-$default_port}"
    if [[ "$web_https_port" =~ ^[1-9][0-9]{0,4}$ ]] && ((web_https_port <= 65535 && web_https_port != 8080)); then break; fi
    echo 'Enter a port from 1 to 65535 other than 8080.'
done

web_cert_dir="/etc/letsencrypt/live/$web_https_domain"
if [[ -f "$site" && "$web_https_domain" == "$default_domain" ]]; then
    previous_cert="$(sed -n 's|^[[:space:]]*ssl_certificate "\(.*\)/fullchain.pem";$|\1|p' "$site")"
    web_cert_dir="${previous_cert:-$web_cert_dir}"
fi
if [[ ! -s "$web_cert_dir/fullchain.pem" || ! -s "$web_cert_dir/privkey.pem" ]]; then
    printf 'Expected fullchain.pem and privkey.pem in %s.\n' "$web_cert_dir"
    read -r -p 'Certificate directory: ' web_cert_dir || exit 1
fi
[[ "$web_cert_dir" =~ ^/[a-zA-Z0-9_./-]+$ && -s "$web_cert_dir/fullchain.pem" && -s "$web_cert_dir/privkey.pem" ]] ||
    fail "provide an absolute directory containing fullchain.pem and privkey.pem"

web_https_origin="https://$web_https_domain:$web_https_port"
if [[ "$web_https_port" == 443 ]]; then web_https_origin="https://$web_https_domain"; fi
exec 9>/run/lock/logban-web-https.lock
flock -n 9 || fail "another LogBan HTTPS setup is running"
build_dir="$(mktemp -d)"
trap 'find "$build_dir" -type f -delete; find "$build_dir" -depth -type d -empty -delete' EXIT
configure_web_https
printf '\nOpen the LogBan panel: %s/\n' "$web_https_origin"
echo 'Default username: admin'
echo 'Password: ******** (the password you set during installation)'
