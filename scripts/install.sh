#!/usr/bin/env bash
set -euo pipefail

readonly service_name="logban.service"
readonly service_user="logban"
readonly service_group="logban"
readonly challenge_service_name="logban-challenge.service"
readonly challenge_user="logban-challenge"
readonly challenge_group="logban-check"
readonly feed_group="logban-soft-feed"
readonly challenge_read_group="logban-challenge-read"
readonly web_user="logban-web"
readonly web_group="logban-web"
readonly binary_path="/usr/local/bin/logban"
readonly config_dir="/etc/logban"
readonly config_path="${config_dir}/config.json"
readonly registration_url="https://logban.itnsk.org/api/v1/registration"
readonly legacy_config_path="/etc/antiddos/config.json"
readonly environment_path="/etc/default/logban"
readonly unit_path="/etc/systemd/system/${service_name}"
readonly legacy_unit_name="logban-legacy.service"
readonly challenge_unit_path="/etc/systemd/system/${challenge_service_name}"
readonly soft_block_dropin_dir="/etc/systemd/system/${service_name}.d"
readonly soft_block_dropin_path="${soft_block_dropin_dir}/soft-block.conf"
readonly challenge_config_dir="/etc/logban-challenge"
readonly challenge_keys_path="${challenge_config_dir}/keys.json"
readonly state_dir="/var/lib/logban"
readonly web_state_dir="/var/lib/logban-web"
readonly web_users_db="/var/lib/logban-web/users.sqlite"
readonly github_repository="it-nsk/logban"
readonly release_tag_pattern='^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'

log_file_override=""
ssh_log_file=""
release_version="latest"
start_service=1
install_web=0
firewall=auto
auto_block=0
install_soft_block=0
auto_captcha=0
captcha_prepared=0
auto_nginx_captcha=0
disable_soft_block=0
confirm_nginx_detached=0
migrate_from_nftables=0
use_local_build=0
legacy_systemd=0
web_admin_created=0
web_admin_missing=0
web_origin=""
registration_preview_only=0
registration_result="SKIP"
registration_status="Skipped (--no-start)."
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
checkout_dir="$(dirname -- "$script_dir")"

usage() {
    cat <<'EOF'
Usage: sudo ./scripts/install.sh [OPTIONS]

Install a verified release or a locally built checkout as systemd services.

Installation:
  --with-web            Install the web management panel and create the initial admin on first install
  --version TAG    Install this release instead of the latest published release
  --local          Use the built binary and deploy files from this checkout (development only)
  --no-start       Install files without enabling or starting the service

Log sources:
  --log-file PATH  Use a single Nginx combined log instead of first-install detection
  --ssh-log-file PATH  Use this SSH syslog file on first install

Firewall:
  --auto-block     Enable real blocking for newly detected rules (default: observe)
  --firewall MODE  Prepare auto (default), nftables or iptables with ipset. Does not enable blocking.

Experimental CAPTCHA:
  --with-captcha   Install the experimental CAPTCHA checker (off by default)
  --setup-captcha-nginx    Install experimental CAPTCHA and try to connect it to Nginx

Diagnostics and help:
  --registration-preview  Preview registration without installing or sending data
  -h, --help       Show this help
  --help-maintenance  Show CAPTCHA removal and migration options

Existing /etc/logban/config.json and SQLite data are preserved.
Fresh installations prefer journald for SSH, then try readable syslog files.
Nginx discovery requires Nginx and Python 3. New rules observe by default.
The installer attempts to install missing prerequisites using the system package manager.
EOF
}

maintenance_usage() {
    cat <<'EOF'
Maintenance:
  --remove-captcha --confirm-nginx-detached
      Stop and remove the CAPTCHA service after disconnecting its Nginx
      includes and reloading Nginx. Keys and configuration are preserved.
  --with-captcha --migrate-from-nftables
      Stop LogBan and remove its validated legacy nftables table offline
      when migrating to CAPTCHA.
EOF
}

fail() {
    if terminal_has_color 2; then
        printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2
    else
        printf 'ERROR: %s\n' "$*" >&2
    fi
    exit 1
}

terminal_has_color() {
    [[ -t "$1" && "${TERM:-dumb}" != dumb && -z "${NO_COLOR:-}" ]]
}

check_web_listener_before_migration() {
    local env_file="" listen="127.0.0.1:8080" value port
    local candidate unit

    # EnvironmentFile must be a regular file. A directory here is silently
    # ignored by systemd; migration preserves such directories as backups.
    for candidate in /etc/default/logban-web /etc/default/antiddos-web; do
        if [[ -f "$candidate" && -z "$env_file" ]]; then
            env_file="$candidate"
        fi
    done

    # A previous installation may have kept the listener override in a
    # systemd unit or drop-in. Resolve those values before falling back to the
    # packaged 127.0.0.1:8080 default.
    for candidate in \
        /etc/systemd/system/antiddos-web.service \
        /etc/systemd/system/logban-web.service \
        /etc/systemd/system/antiddos-web.service.d/*.conf \
        /etc/systemd/system/logban-web.service.d/*.conf; do
        [[ -f "$candidate" ]] || continue
        value="$(sed -n 's/^[[:space:]]*Environment=.*\(LOGBAN_WEB_LISTEN\|ANTIDDOS_WEB_LISTEN\)=\([^[:space:]]*\).*/\2/p' "$candidate" | tail -n 1)"
        value="${value%\"}"
        value="${value#\"}"
        [[ -n "$value" ]] && listen="$value"
    done
    if [[ -n "$env_file" ]]; then
        value="$(sed -n 's/^[[:space:]]*LOGBAN_WEB_LISTEN[[:space:]]*=[[:space:]]*//p; s/^[[:space:]]*ANTIDDOS_WEB_LISTEN[[:space:]]*=[[:space:]]*//p' "$env_file" | tail -n 1)"
        value="${value%\"}"
        value="${value#\"}"
        [[ -n "$value" ]] && listen="$value"
    fi
    port="${listen##*:}"
    [[ "$port" =~ ^[0-9]+$ ]] || fail "invalid web listener ${listen} in ${env_file:-the service defaults}"

    # The migration helper stops the old web unit immediately afterwards, so
    # its own listener is allowed. Any other listener must be resolved first.
    for unit in logban-web.service antiddos-web.service; do
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            return 0
        fi
    done
    if ss -H -ltn "sport = :${port}" 2>/dev/null | awk 'NF { found=1 } END { exit found ? 0 : 1 }'; then
        fail "web listener ${listen} is already occupied; configure LOGBAN_WEB_LISTEN in /etc/default/logban-web or stop the owning service before upgrading"
    fi
}

summary_row() {
    local label="$1" color="$2" item="$3" detail="$4"
    if terminal_has_color 1; then
        printf '  \033[%sm%-6s\033[0m  %-13s %s\n' "$color" "$label" "$item" "$detail"
    else
        printf '  %-6s  %-13s %s\n' "$label" "$item" "$detail"
    fi
}

print_install_summary() {
    local help port
    printf '\n%s\n%s\n' 'LogBan installation summary' '────────────────────────────────────────────────────────'
    if ((start_service)); then
        summary_row OK '1;32' 'Daemon' "Running (${service_name})"
    else
        summary_row WAIT '1;33' 'Daemon' 'Start deferred (--no-start)'
    fi
    if ((!install_web)); then
        summary_row SKIP '1;33' 'Web panel' 'Not installed'
    elif ((!start_service)); then
        summary_row WAIT '1;33' 'Web panel' 'Start deferred (--no-start)'
    elif [[ -n "$web_origin" ]]; then
        summary_row OK '1;32' 'Web panel' "$web_origin"
    else
        summary_row WARN '1;33' 'Web panel' 'Running. Check the URL with: sudo journalctl -u logban-web'
    fi
    if ((install_soft_block)); then
        if ((start_service)); then
            summary_row OK '1;32' 'CAPTCHA' "Running (${challenge_service_name})"
        else
            summary_row WAIT '1;33' 'CAPTCHA' 'Start deferred (--no-start)'
        fi
    fi
    case "$registration_result" in
        OK) summary_row OK '1;32' 'Registration' "$registration_status" ;;
        *) summary_row "$registration_result" '1;33' 'Registration' "$registration_status" ;;
    esac
    printf '\n  Configuration:   %s\n' "$config_path"

    help="$("$binary_path" --help 2>/dev/null || true)"
    if [[ "$help" != *install-summary* ]]; then
        summary_row WARN '1;33' 'Configuration' 'This release does not provide a summary of sources and rules.'
    elif ! "$binary_path" install-summary --config "$config_path" --log-file "$configured_log"; then
        summary_row WARN '1;33' 'Configuration' 'Could not summarize the configuration. See the error above.'
    fi

    printf '\n  Next steps\n'
    if ((!start_service)); then
        printf '    Review %s and rerun the installer without --no-start.\n' "$config_path"
    elif ((web_admin_missing)); then
        printf '    Create a panel administrator: sudo -u %s %s user add --role admin admin\n' "$web_user" "$binary_path"
    fi
    if ((start_service && install_web)); then
        if [[ "$web_origin" =~ ^http://127\.0\.0\.1:([0-9]+)$ ]]; then
            port="${BASH_REMATCH[1]}"
            printf '    On your computer, open an SSH tunnel: ssh -N -L %s:127.0.0.1:%s <ssh-user>@<server-address>\n' "$port" "$port"
        fi
        if [[ -n "$web_origin" ]]; then
            printf '    Open the panel in your browser: %s\n' "$web_origin"
        fi
        if ((web_admin_created)); then
            echo '    Username: admin'
            echo '    Password: ******** (the password you set during installation)'
        fi
        echo '    In Rules and filters, review the log sources and rules, then save any changes.'
    fi
    printf '    Check the service: sudo systemctl status %s\n' "$service_name"
    if ((start_service && install_soft_block)); then
        printf '    CAPTCHA keys: %s (preserved on upgrades).\n' "$challenge_keys_path"
        if ((captcha_prepared)); then
            echo '    Review captcha-homepage in Rules and select soft_block when ready.'
        else
            printf '    Add the Nginx worker account to %s, then restart Nginx before enabling generated includes.\n' "$challenge_group"
        fi
    fi

    if systemctl is-active --quiet docker.service 2>/dev/null; then
        cat <<'EOF'

  Docker log paths (Compose example)
    Nginx container: /var/log/nginx/{access.log,error.log}
    Linux host:      /srv/logban/nginx-logs/{access.log,error.log}
    LogBan container: /logs/nginx/{access.log,error.log} (read-only)

    LogBan on the host reads /etc/logban/config.json. On first install,
    discovery runs nginx -T on the host. For a container access log, pass
    --log-file /srv/logban/nginx-logs/access.log. For both logs, use --no-start,
    set log_sources to the host paths, then rerun without --no-start.

    LogBan in Docker starts directly from Compose. Compose mounts
    examples/docker-nginx-host/logban.container.json at /etc/logban/config.json.
    Set log_sources to the paths under /logs/nginx in that config.
EOF
    fi
}

package_for_command() {
    case "$1" in
        setfacl|getfacl) echo acl ;;
        nft) echo nftables ;;
        modprobe) echo kmod ;;
        runuser|setpriv) echo util-linux ;;
        *) echo "$1" ;;
    esac
}

ensure_dependencies() {
    local name package manager=""
    local -a packages=() missing=()
    for name in "$@"; do
        command -v "$name" >/dev/null && continue
        missing+=("$name")
        package="$(package_for_command "$name")"
        if [[ " ${packages[*]-} " != *" $package "* ]]; then
            packages+=("$package")
        fi
    done
    if [[ -z "${missing[0]-}" ]]; then
        return 0
    fi
    for manager in apt-get dnf yum pacman zypper; do
        if command -v "$manager" >/dev/null; then
            break
        fi
    done
    command -v "$manager" >/dev/null ||
        fail "missing commands: ${missing[*]}; install packages: ${packages[*]}, then rerun the installer"
    echo "Installing missing prerequisites: ${packages[*]}"
    if [[ "$manager" == apt-get ]]; then
        DEBIAN_FRONTEND=noninteractive apt-get update ||
            fail "apt-get update failed; check the package repositories, install ${packages[*]}, then rerun the installer"
    fi
    local -a install_cmd
    case "$manager" in
        # Avoid refreshing only the sync database or upgrading the entire Arch host.
        pacman) install_cmd=(pacman -S --needed --noconfirm) ;;
        zypper) install_cmd=(zypper --non-interactive install) ;;
        *) install_cmd=("$manager" install -y) ;;
    esac
    DEBIAN_FRONTEND=noninteractive "${install_cmd[@]}" "${packages[@]}" ||
        fail "could not install ${packages[*]}; run 'sudo ${install_cmd[*]} ${packages[*]}' and rerun the installer"
    for name in "${missing[@]}"; do
        command -v "$name" >/dev/null ||
            fail "missing command '$name' after package installation; install the package providing '$name' and rerun the installer"
    done
}

# Probe the running kernel as well as userspace. Never add a table or
# change live rules while deciding which backend can be used.
nft_ready() {
    command -v nft >/dev/null && nft -c "add table inet logban_probe_$$" >/dev/null 2>&1
}

iptables_ready() {
    local tool
    for tool in iptables ip6tables ipset; do
        command -v "$tool" >/dev/null || return 1
    done
    if command -v modprobe >/dev/null; then
        modprobe -n ip_set_hash_ip && modprobe -n xt_set || return 1
    fi
    ipset list -n >/dev/null && iptables -S INPUT >/dev/null && ip6tables -S INPUT >/dev/null
}

prepare_iptables() {
    local modules module
    # EL minimal images may lack ipset modules. Match the booted kernel.
    if command -v dnf >/dev/null; then
        ensure_dependencies modprobe
        if ! modprobe -n ip_set_hash_ip || ! modprobe -n xt_set; then
            modules="kernel-modules-extra-$(uname -r)"
            dnf -q list --available "$modules" >/dev/null ||
                fail "$modules unavailable; boot a kernel with matching modules or use --firewall auto"
            dnf install -y "$modules" ||
                fail "install $modules for the running kernel or boot a kernel with matching modules, then retry"
        fi
        if ! command -v iptables >/dev/null || ! command -v ip6tables >/dev/null; then
            dnf install -y iptables-nft || fail "install iptables and ip6tables for this distribution"
        fi
    fi
    ensure_dependencies iptables ipset
    command -v ip6tables >/dev/null || fail "install the package providing ip6tables"
    if command -v modprobe >/dev/null; then
        for module in ip_set_hash_ip xt_set; do
            modprobe "$module" || fail "cannot load $module for $(uname -r); check matching kernel modules"
        done
    fi
    iptables_ready || fail "iptables/ipset is not usable on the running kernel"
}

grant_nginx_log_access() {
    local path="$1"
    local dir=/var/log/nginx
    case "$path" in
        "$dir/access.log"|"$dir/error.log") ;;
        *) return 0 ;;
    esac
    [[ -d "$dir" && "$(cd -P -- "$dir" && pwd)" == "$dir" ]] || return 0
    if [[ "$(stat -c '%u' "$dir")" != 0 ]]; then
        # Leap ships a private nginx-owned directory with readable logs.
        # Grant directory access only for the package layout. Never follow or
        # change entries controlled by the Nginx worker as root.
        if [[ -f /etc/os-release ]] && grep -Eq '^ID="?opensuse-leap"?$' /etc/os-release &&
            [[ "$(stat -c '%U:%G:%a' "$dir")" == nginx:nginx:750 ]]; then
            ensure_dependencies setfacl
            setfacl -n -m "u:$service_user:r-x" "$dir" ||
                fail "could not grant $service_user read/watch access on $dir"
        fi
        return 0
    fi
    if [[ -L "$path" || ( -e "$path" && ! -f "$path" ) ]]; then
        return 0
    fi
    # Some distribution tmpfiles rules reapply 0711 on boot, masking the
    # read bit required by inotify even though the named ACL is still present.
    # Limit the fix to this stock layout and leave administrator files intact.
    local acl_file=/etc/tmpfiles.d/zz-logban-nginx.conf
    if grep -Eq '^[dDzZ][+!~-]*[[:space:]]+/var/log/nginx/?[[:space:]]+0?711[[:space:]]' /usr/lib/tmpfiles.d/*.conf 2>/dev/null &&
        [[ ! -e "$acl_file" && ! -L "$acl_file" ]]; then
        mkdir -p /etc/tmpfiles.d
        printf 'a+ /var/log/nginx - - - - u:%s:r-x,m::r-x\n' "$service_user" > "$acl_file"
    fi
    if [[ ! -f /etc/almalinux-release ]] &&
        runuser -u "$service_user" -- test -r "$dir" &&
        runuser -u "$service_user" -- test -x "$dir" &&
        { [[ ! -e "$path" ]] || runuser -u "$service_user" -- test -r "$path"; }; then
        return 0
    fi
    ensure_dependencies setfacl
    # AlmaLinux logrotate creates the next files with mode 0640. The default
    # ACL preserves read access on those files, while the directory ACL lets
    # the daemon watch for replacement of the current file.
    setfacl -m "u:$service_user:rx,d:u:$service_user:r--" "$dir" ||
        fail "could not configure read/watch access on $dir; grant $service_user r-x on the directory and read access on rotated log files, then rerun"
    if [[ -f "$path" ]] && ! runuser -u "$service_user" -- test -r "$path"; then
        [[ "$(stat -c '%h' "$path")" == 1 ]] || return 0
        setfacl -m "u:$service_user:r--" "$path" ||
            fail "could not configure read access on $path; grant $service_user read access and rerun"
    fi
}

grant_nginx_logs_from_json() {
    local file="$1" kind="$2" stock_logs path
    stock_logs="$(python3 -c '
import json, sys
document = json.load(sys.stdin)
sources = document.get("log_sources") or {}
if sys.argv[1] == "inventory":
    paths = set(sources)
else:
    paths = {document.get("log_file")}
    for source in sources.values():
        if isinstance(source, str):
            paths.add(source)
        else:
            paths.add(source.get("path"))
            paths.update(source.get("paths") or [])
for path in ("/var/log/nginx/access.log", "/var/log/nginx/error.log"):
    if path in paths:
        print(path)
' "$kind" < "$file")" || fail "could not read log paths in $file; correct the JSON and rerun the installer"
    while IFS= read -r path; do
        grant_nginx_log_access "$path"
    done <<< "$stock_logs"
}

service_start_failed() {
    local unit="$1" reason="$2"
    systemctl status "$unit" --no-pager --full >&2 || true
    journalctl -u "$unit" -n 30 --no-pager >&2 || true
    if [[ "$unit" == "$service_name" ]]; then
        fail "$unit: $reason. Use the errors above to install any missing package, correct log paths in $config_path, or grant $service_user read access to the log and read/search access to its directory. Then rerun the installer."
    fi
    fail "$unit: $reason. Fix the reported problem above, then rerun the installer."
}

# A prepared CAPTCHA log is created by Nginx only after the operator has
# connected the generated configuration. Ordinary missing logs remain errors.
missing_logs_only_captcha() {
    local messages="$1"
    command -v python3 >/dev/null || return 1
    python3 -c '
import json, os, shlex, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        doc = json.load(f)
    names = {name for site in (doc.get("soft_block") or {}).get("sites", {}).values()
             for name in site.get("log_sources", [])}
    paths = set()
    for name in names:
        item = doc.get("log_sources", {}).get(name)
        if isinstance(item, str):
            paths.add(os.path.normpath(item))
        elif isinstance(item, dict):
            paths.update(os.path.normpath(p) for p in ([item.get("path")] + (item.get("paths") or [])) if isinstance(p, str) and p)
    found = []
    for line in sys.stdin:
        if "log file does not exist; waiting for creation" not in line:
            continue
        fields = dict(part.split("=", 1) for part in shlex.split(line) if "=" in part)
        if "path" not in fields:
            sys.exit(1)
        found.append(os.path.normpath(fields["path"]))
    sys.exit(0 if found and all(p in paths for p in found) else 1)
except (OSError, ValueError, TypeError, AttributeError):
    sys.exit(1)
' "$config_path" <<< "$messages"
}

wait_for_service() {
    local unit="$1" since="$2" marker="$3"
    local status pid="" first_ready_pid="" entry messages
    local origin_pattern='msg="web interface started"[^[:cntrl:]]* origin=(https?://[^[:space:][:cntrl:]]+)'
    local attempt
    for ((attempt=0; attempt<30; attempt++)); do
        status="$(systemctl show "$unit" -p MainPID -p ActiveState -p SubState)" ||
            service_start_failed "$unit" "could not query the service state"
        if [[ "$status" == *'ActiveState=failed'* || "$status" == *'SubState=auto-restart'* ]]; then
            service_start_failed "$unit" "the process exited during startup"
        fi
        pid=""
        while IFS= read -r entry; do
            if [[ "$entry" == MainPID=* ]]; then
                pid="${entry#MainPID=}"
            fi
        done <<< "$status"
        if [[ -n "$first_ready_pid" && "$first_ready_pid" != "$pid" ]]; then
            service_start_failed "$unit" "the process restarted after reporting readiness"
        fi
        if [[ "$pid" =~ ^[1-9][0-9]*$ && "$status" == *'ActiveState=active'* ]]; then
            messages="$(journalctl -b --since "$since" --no-pager -o cat "_SYSTEMD_UNIT=$unit" "_PID=$pid")" ||
                service_start_failed "$unit" "could not read startup messages"
            if [[ "$unit" == "$service_name" && "$messages" == *'msg="log file does not exist; waiting for creation"'* ]]; then
                if missing_logs_only_captcha "$messages"; then
                    echo "      [INFO] CAPTCHA log is not created yet; Nginx will create it when the site configuration is applied."
                else
                    service_start_failed "$unit" "create the missing log shown above or point $config_path to an existing log"
                fi
            fi
            if [[ "$messages" == *"msg=\"$marker\""* ]]; then
                if [[ "$first_ready_pid" == "$pid" ]]; then
                    if [[ "$unit" == logban-web.service && "$messages" =~ $origin_pattern ]]; then
                        web_origin="${BASH_REMATCH[1]}"
                    fi
                    return 0
                fi
                first_ready_pid="$pid"
            fi
        elif [[ -n "$first_ready_pid" ]]; then
            service_start_failed "$unit" "the process stopped after reporting readiness"
        fi
        sleep 1
    done
    service_start_failed "$unit" "the process did not confirm readiness"
}

json_escape() {
    local value="$1"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    value="${value//$'\t'/\\t}"
    value="${value//$'\r'/\\r}"
    printf '%s' "$value"
}

valid_email() {
    local email_pattern='^[A-Za-z0-9.!#$%&*+/=?^_`{|}~-]+@[A-Za-z0-9-]+([.][A-Za-z0-9-]+)+$'
    [[ "$1" =~ $email_pattern ]]
}

detect_registration_domain() {
    local discovery="$1" active_log="$2" inventory_json="$3"

    [[ -r "$config_path" ]] && command -v python3 >/dev/null || return 0
    if [[ -z "$inventory_json" ]]; then
        [[ -f "$discovery" ]] && command -v nginx >/dev/null || return 0
        inventory_json="$(python3 "$discovery" --with-logs 2>/dev/null)" || return 0
    fi

    python3 - "$config_path" "$active_log" 3<<<"$inventory_json" <<'PYTHON'
import json
import os
import re
import sys

with os.fdopen(3) as inventory_file:
    domains = json.load(inventory_file)["domains"]

config_path, active_log = sys.argv[1:]
if active_log:
    paths = [active_log]
else:
    with open(config_path, encoding="utf-8") as config_file:
        config = json.load(config_file)
    paths = [config.get("log_file")]
    for source in (config.get("log_sources") or {}).values():
        if isinstance(source, str):
            paths.append(source)
        elif (source.get("format") or "nginx_combined").startswith("nginx_"):
            paths.extend([source.get("path"), *(source.get("paths") or [])])

configured_paths = {os.path.realpath(path) for path in paths if path}
label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
hostname = re.compile(rf"(?:{label}\.)+{label}")
matches = {
    host for host, logs in domains.items()
    if len(host) <= 253 and hostname.fullmatch(host) and not host.rsplit(".", 1)[-1].isdigit()
    and any(os.path.realpath(log) in configured_paths for log in logs)
}
if matches:
    print(min(matches, key=lambda host: (host.count("."), host)))
PYTHON
}

valid_registration_domain() {
    local domain="$1"
    local label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
    local domain_pattern="^(${label}\.)+${label}$"
    local suffix="${domain##*.}"
    [[ ${#domain} -le 253 && "$domain" =~ $domain_pattern && ! "$suffix" =~ ^[0-9]+$ ]]
}

register_installation() {
    local email domain suggested_domain domain_prompt entered_domain consent payload status

    registration_status="Skipped (non-interactive installation)."
    [[ -t 0 && -t 1 ]] || return 0
    registration_status="Skipped by operator."
    echo
    echo "LogBan registration"
    while :; do
        read -r -p "  Email (leave blank to skip): " email || return 0
        [[ -n "$email" ]] || return 0
        if [[ ${#email} -le 254 ]] && valid_email "$email"; then
            break
        fi
        echo "  Enter a valid email address, for example admin@example.com."
    done

    suggested_domain="$(detect_registration_domain "$@" 2>/dev/null)" || suggested_domain=""
    if [[ -n "$suggested_domain" ]]; then
        domain_prompt="  Domain [$suggested_domain]: "
    else
        domain_prompt='  Domain (leave blank to skip): '
    fi
    while :; do
        read -r -p "$domain_prompt" entered_domain || return 0
        entered_domain="${entered_domain,,}"
        domain="${entered_domain:-$suggested_domain}"
        if [[ -z "$domain" ]] || valid_registration_domain "$domain"; then
            break
        fi
        echo '  Enter a domain name without a scheme, port, or path, for example example.org.'
    done
    echo "  Domain selected: ${domain:-none}"
    echo "  logban.itnsk.org receives your email, the selected domain if provided, and the IP of this connection."
    if ((registration_preview_only)); then
        echo "  Preview complete. No data was sent."
        return 0
    fi
    read -r -p "  Register this installation? [y/N]: " consent || return 0
    case "${consent,,}" in
        y|yes) ;;
        *) return 0 ;;
    esac

    if [[ -n "$domain" ]]; then
        printf -v payload '{"email":"%s","domain":"%s"}' "$(json_escape "$email")" "$domain"
    else
        printf -v payload '{"email":"%s"}' "$(json_escape "$email")"
    fi

    if ! status="$(printf '%s' "$payload" | curl --disable --silent --show-error \
        --connect-timeout 5 --max-time 10 --output /dev/null --write-out '%{http_code}' \
        --header 'Content-Type: application/json' --data-binary @- "$registration_url")"; then
        registration_result="WARN"
        registration_status="Registration request failed."
        return 0
    fi
    case "$status" in
        201) registration_result="OK"; registration_status="Registration complete." ;;
        409) registration_result="WARN"; registration_status="This email is already registered." ;;
        *) registration_result="WARN"; registration_status="Registration failed (HTTP $status)." ;;
    esac
}

while (($# > 0)); do
    case "$1" in
        --log-file)
            (($# >= 2)) || fail "--log-file requires a path"
            log_file_override="$2"
            shift 2
            ;;
        --ssh-log-file)
            (($# >= 2)) || fail "--ssh-log-file requires a path"
            [[ "$2" == /* && "$2" != *[[:cntrl:]]* ]] || fail "--ssh-log-file requires an absolute path on one line"
            ssh_log_file="$2"
            shift 2
            ;;
        --version)
            (($# >= 2)) || fail "--version requires a tag"
            release_version="$2"
            shift 2
            ;;
        --auto-block)
            auto_block=1
            shift
            ;;
        --firewall)
            (($# >= 2)) || fail "--firewall requires auto, nftables or iptables"
            case "$2" in
                auto|nftables|iptables) firewall="$2" ;;
                *) fail "--firewall requires auto, nftables or iptables" ;;
            esac
            shift 2
            ;;
        --with-web)
            install_web=1
            shift
            ;;
        --registration-preview)
            registration_preview_only=1
            shift
            ;;
        --with-captcha)
            install_soft_block=1
            shift
            ;;
        --remove-captcha)
            disable_soft_block=1
            shift
            ;;
        --confirm-nginx-detached)
            confirm_nginx_detached=1
            shift
            ;;
        --migrate-from-nftables)
            migrate_from_nftables=1
            shift
            ;;
        --local)
            use_local_build=1
            shift
            ;;
        --no-start)
            start_service=0
            shift
            ;;
        --help-maintenance)
            maintenance_usage
            exit 0
            ;;
        --setup-captcha-nginx)
            auto_nginx_captcha=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "unknown option: $1"
            ;;
    esac
done

if ((registration_preview_only)); then
    register_installation "${script_dir}/discover-nginx-domains.py" "$log_file_override" ""
    exit 0
fi

((EUID == 0)) || fail "run this script through sudo"

if ((auto_nginx_captcha)); then
    ((start_service)) || fail "--setup-captcha-nginx cannot be used with --no-start"
    install_soft_block=1
fi
if ((install_soft_block && disable_soft_block)); then
    fail "--with-captcha and --remove-captcha cannot be used together"
fi
if ((confirm_nginx_detached && !disable_soft_block)); then
    fail "--confirm-nginx-detached requires --remove-captcha"
fi
if ((migrate_from_nftables && !install_soft_block)); then
    fail "--migrate-from-nftables requires --with-captcha"
fi

if ((auto_nginx_captcha)); then
    echo "WARNING: Experimental CAPTCHA integration may modify Nginx configuration and reload Nginx. Back up your configuration first." >&2
fi

# Keep an existing soft-block installation intact when the operator upgrades
# the main daemon without repeating --with-captcha.
if [[ -f "$challenge_unit_path" || -f /etc/systemd/system/antiddos-challenge.service ]]; then
    install_soft_block=1
fi

if ((disable_soft_block)); then
    command -v systemctl >/dev/null || fail "required command is not installed: systemctl"
    command -v rm >/dev/null || fail "required command is not installed: rm"
    ((confirm_nginx_detached)) || fail "remove generated Nginx includes, run nginx -t and reload Nginx, then repeat with --confirm-nginx-detached"
    if systemctl is-active --quiet "$challenge_service_name" || \
        systemctl is-enabled --quiet "$challenge_service_name"; then
        systemctl disable --now "$challenge_service_name"
    fi
    if [[ -e "$challenge_unit_path" || -L "$challenge_unit_path" ]]; then
        rm -f -- "$challenge_unit_path"
    fi
    systemctl daemon-reload
    echo "Challenge checker disabled and its unit removed after explicit Nginx-detached confirmation."
    echo "Keys, feed drop-in, groups, daemon, and database are preserved."
    echo "Reinstall the checker with: sudo bash scripts/install.sh --with-captcha"
    exit 0
fi

if [[ -n "$log_file_override" ]]; then
    [[ "$log_file_override" == /* ]] || fail "--log-file must be an absolute path"
    [[ "$log_file_override" != *$'\n'* && "$log_file_override" != *$'\r'* ]] || fail "--log-file must be one line"
    named_sources_pattern='"log_sources"[[:space:]]*:[[:space:]]*\{[[:space:]]*"'
    if { [[ -f "$config_path" ]] && [[ $(<"$config_path") =~ $named_sources_pattern ]]; } || \
        { [[ -f "$legacy_config_path" ]] && [[ $(<"$legacy_config_path") =~ $named_sources_pattern ]]; }; then
        fail "--log-file cannot override named log_sources; edit the existing config instead"
    fi
fi
if [[ -n "$ssh_log_file" ]]; then
    [[ -z "$log_file_override" ]] || fail "--log-file selects single-source mode and cannot be combined with --ssh-log-file"
    [[ ! -e "$config_path" && ! -L "$config_path" && ! -e "$legacy_config_path" && ! -L "$legacy_config_path" ]] || fail "--ssh-log-file applies only to first install; add the source in the panel or edit ${config_path}"
fi
if [[ "$release_version" != "latest" ]]; then
    [[ "$release_version" =~ $release_tag_pattern ]] || \
        fail "--version must look like v0.1.0"
fi

if [[ -f /etc/systemd/system/logban-web.service || -f /etc/systemd/system/antiddos-web.service ]]; then
    install_web=1
fi
systemd_version="$(systemctl --version | awk 'NR == 1 { print $2 }')"
if [[ "$systemd_version" =~ ^[0-9]+$ ]] && ((systemd_version < 229)); then
    legacy_systemd=1
fi
if ((auto_nginx_captcha && install_web && start_service)) && [[ "$systemd_version" =~ ^[0-9]+$ ]] && ((systemd_version >= 247)); then
    if [[ ! -e "$config_path" && ! -L "$config_path" && ! -e "$legacy_config_path" && ! -L "$legacy_config_path" && -z "$log_file_override" ]]; then
        auto_captcha=1
    fi
fi

for command in sha256sum install mktemp getent groupadd useradd usermod \
    chown chmod systemctl journalctl sed head tail stat dirname mv rm awk \
    sleep uname date id; do
    command -v "$command" >/dev/null || fail "install the package providing '$command' and rerun the installer"
done
dependencies=(curl tar runuser setpriv)
if ((install_soft_block)); then
    # The Nginx connector is intentionally shipped as a small Python helper.
    # soft-block installations must therefore always provide python3, including
    # upgrades that preserve an existing configuration.
    dependencies+=(openssl logrotate python3)
fi
if ((migrate_from_nftables)); then
    dependencies+=(nft)
fi
# Legacy custom log trees can carry ACL entries for the old service account.
# Ensure the migration helper can inspect and copy those entries before it
# stops the old daemon. Only a real, non-symlink legacy config enables this.
if [[ -d /etc/antiddos && ! -L /etc/antiddos && -f /etc/antiddos/config.json ]] &&
    id -u antiddos >/dev/null 2>&1; then
    dependencies+=(python3 getfacl setfacl)
fi
ensure_dependencies "${dependencies[@]}"

starter_action=dry_run
if ((auto_block)); then
    [[ ! -e "$config_path" && ! -e "$legacy_config_path" && -z "$log_file_override" ]] ||
        fail "--auto-block only applies to first-install discovery; edit existing rules explicitly"
    (( !legacy_systemd )) || fail "--auto-block requires a supported systemd service"
fi
# Explicit choices prepare only the requested backend, also on upgrades.
# Never rewrite existing actions or silently substitute another backend.
backend=""
case "$firewall" in
    nftables)
        ensure_dependencies nft
        nft_ready || fail "nftables is unavailable on the running kernel"
        backend=nftables
        ;;
    iptables)
        iptables_ready 2>/dev/null || prepare_iptables
        backend=iptables
        ;;
    auto)
        # Reuse an existing stack before installing packages. Subshells
        # contain fail() so unavailable packages do not prevent observation.
        if (( !legacy_systemd )) && [[ ! -e "$config_path" && ! -e "$legacy_config_path" ]]; then
            if nft_ready; then
                backend=nftables
            elif iptables_ready 2>/dev/null; then
                backend=iptables
            elif ! command -v nft >/dev/null && (ensure_dependencies nft) && nft_ready; then
                backend=nftables
            elif (prepare_iptables); then
                backend=iptables
            fi
            [[ -n "$backend" ]] || echo "WARNING: No firewall available" >&2
        fi
        ;;
esac
if [[ -n "$backend" ]]; then
    echo "      Firewall: $backend"
fi
if ((auto_block)); then
    [[ -n "$backend" ]] || fail "no usable firewall for --auto-block"
    starter_action="$backend"
fi

build_dir="$(mktemp -d /tmp/logban-install.XXXXXX)"
config_tmp=""
cleanup() {
    [[ -z "$config_tmp" ]] || rm -f -- "$config_tmp"
    rm -rf "$build_dir"
}
trap cleanup EXIT

case "$(uname -m)" in
    x86_64|amd64)
        release_arch="amd64"
        ;;
    *)
        fail "unsupported architecture: $(uname -m); available release architecture: amd64"
        ;;
esac

asset="logban-linux-${release_arch}.tar.gz"
checksum_asset="${asset}.sha256"
if ((use_local_build)); then
    echo "[1/7] Using the local build from ${checkout_dir}"
    [[ -x "${checkout_dir}/logban" ]] || fail "local binary is missing; build it first with go build -o logban ./cmd/logban"
    for payload in logban.service logban-legacy.service logban-legacy-modules.conf logban-web.service config.example.json config.security.example.json logban.env.example; do
        [[ -f "${checkout_dir}/deploy/${payload}" ]] || fail "local checkout is missing deploy/${payload}"
    done
    install -m 0755 "${checkout_dir}/logban" "${build_dir}/logban"
    install -m 0644 "${checkout_dir}/deploy/logban.service" "${build_dir}/logban.service"
    install -m 0644 "${checkout_dir}/deploy/logban-legacy.service" "${build_dir}/logban-legacy.service"
    install -m 0644 "${checkout_dir}/deploy/logban-legacy-modules.conf" "${build_dir}/logban-legacy-modules.conf"
    install -m 0644 "${checkout_dir}/deploy/logban-web.service" "${build_dir}/logban-web.service"
    install -m 0644 "${checkout_dir}/deploy/config.example.json" "${build_dir}/config.example.json"
    install -m 0644 "${checkout_dir}/deploy/config.security.example.json" "${build_dir}/config.security.example.json"
    install -m 0644 "${checkout_dir}/deploy/logban.env.example" "${build_dir}/logban.env.example"
    install -m 0755 "${script_dir}/migrate-legacy-install.sh" "${build_dir}/migrate-legacy-install.sh"
    if [[ -f "${script_dir}/discover-nginx-domains.py" ]]; then
        install -m 0644 "${script_dir}/discover-nginx-domains.py" "${build_dir}/discover-nginx-domains.py"
    fi
    if ((install_soft_block)); then
        for payload in logban-challenge.service logban-soft-block.conf; do
            [[ -f "${checkout_dir}/deploy/${payload}" ]] || fail "local checkout is missing deploy/${payload}"
            install -m 0644 "${checkout_dir}/deploy/${payload}" "${build_dir}/${payload}"
        done
    fi
else
    release_root="https://github.com/${github_repository}/releases"
    if [[ "$release_version" == "latest" ]]; then
        release_page="$(curl --fail --location --silent --show-error --head \
            --output /dev/null --write-out '%{url_effective}' "${release_root}/latest")" ||
            fail "could not resolve the latest GitHub release"
        release_version="${release_page#"$release_root/tag/"}"
        [[ "$release_page" == "$release_root/tag/"* && "$release_version" =~ $release_tag_pattern ]] ||
            fail "GitHub did not return a valid release tag"
    fi
    release_url="${release_root}/download/${release_version}"
    echo "[1/7] Downloading logban ${release_version} for linux/${release_arch}"
    curl --fail --location --silent --show-error \
        "${release_url}/${asset}" \
        --output "${build_dir}/${asset}"
    curl --fail --location --silent --show-error \
        "${release_url}/${checksum_asset}" \
        --output "${build_dir}/${checksum_asset}"
    (
        cd "$build_dir"
        sha256sum --check "$checksum_asset"
        tar -xzf "$asset"
    )
fi

for payload in logban logban.service logban-legacy.service logban-legacy-modules.conf config.example.json config.security.example.json logban.env.example; do
    [[ -f "${build_dir}/${payload}" ]] || fail "release archive is missing ${payload}"
done
log_source_help="$("${build_dir}/logban" log-sources --help 2>&1 || true)"
ssh_discovery=0
if [[ "$log_source_help" == *discover-ssh* ]]; then
    ssh_discovery=1
elif [[ -n "$ssh_log_file" ]]; then
    fail "this release does not support --ssh-log-file"
fi
if ((install_soft_block)); then
    for payload in logban-challenge.service logban-soft-block.conf; do
        [[ -f "${build_dir}/${payload}" ]] || fail "installation payload is missing ${payload}"
    done
fi

# Keep an existing web installation enabled and writable during upgrades.
if [[ -f /etc/systemd/system/logban-web.service ]]; then
    install_web=1
fi
if ((install_web)); then
    [[ -f "${build_dir}/logban-web.service" ]] || fail "release has no web UI; install a release containing the web feature"
    command -v ss >/dev/null || fail "install the package providing 'ss' and rerun the installer"
    check_web_listener_before_migration
fi
[[ -x "${build_dir}/migrate-legacy-install.sh" ]] ||
    fail "installation payload is missing executable migrate-legacy-install.sh"
"${build_dir}/migrate-legacy-install.sh"
if ((migrate_from_nftables)); then
    echo "      Stopping ${service_name} for offline nftables migration"
    systemctl stop "$service_name"
fi

echo "[2/7] Creating service account"
if ! getent group "$service_group" >/dev/null; then
    groupadd --system "$service_group"
fi
if ! getent passwd "$service_user" >/dev/null; then
    useradd \
        --system \
        --gid "$service_group" \
        --home-dir "$state_dir" \
        --shell /usr/sbin/nologin \
        "$service_user"
fi
if ((install_soft_block)); then
    getent group "$feed_group" >/dev/null || groupadd --system "$feed_group"
    getent group "$challenge_group" >/dev/null || groupadd --system "$challenge_group"
    getent group "$challenge_read_group" >/dev/null || groupadd --system "$challenge_read_group"
    if ! getent passwd "$challenge_user" >/dev/null; then
        useradd --system --gid "$challenge_group" --home-dir /nonexistent \
            --shell /usr/sbin/nologin --groups "$feed_group,$challenge_read_group" "$challenge_user"
    fi
    usermod -a -G "$feed_group,$challenge_read_group" "$challenge_user"
    usermod -a -G "$challenge_read_group" "$service_user"
    if command -v ps >/dev/null; then
        mapfile -t nginx_workers < <(ps -eo user:64=,comm=,args= | awk '$2 == "nginx" && $0 ~ /nginx: worker process/ {print $1}' | sort -u)
        for nginx_worker in "${nginx_workers[@]}"; do
            if getent passwd "$nginx_worker" >/dev/null && [[ "$nginx_worker" != root ]]; then
                usermod -a -G "$challenge_group" "$nginx_worker"
                echo "      Nginx worker $nginx_worker is in $challenge_group; restart Nginx when applying CAPTCHA configuration."
            fi
        done
    fi
fi

echo "[3/7] Installing binary, units, and configuration templates"
install -d -o root -g "$service_group" -m 0750 "$config_dir"
install -d -o "$service_user" -g "$service_group" -m 0700 "$state_dir"
if ((legacy_systemd)); then
    install -d -o root -g "$service_group" -m 0750 /run/logban
fi

install -o root -g root -m 0755 "${build_dir}/logban" "${binary_path}.new"
mv -f "${binary_path}.new" "$binary_path"
if ((legacy_systemd)); then
    echo "      Using legacy systemd unit (systemd ${systemd_version}); firewall actions run as root"
    install -o root -g root -m 0644 "${build_dir}/logban-legacy.service" "$unit_path"
    install -d -m 0755 /etc/modules-load.d
    install -o root -g root -m 0644 "${build_dir}/logban-legacy-modules.conf" /etc/modules-load.d/logban-legacy.conf
    if command -v modprobe >/dev/null; then
        for module in ip_tables iptable_filter ip6_tables ip6table_filter ip_set ip_set_hash_ip xt_set; do
            modprobe "$module" || echo "WARNING: could not load kernel module ${module}; firewall backend may be unavailable" >&2
        done
    fi
else
    install -o root -g root -m 0644 "${build_dir}/logban.service" "$unit_path"
fi

if ((install_soft_block)); then
    install -d -o root -g root -m 0700 "$challenge_config_dir"
    [[ ! -L "$challenge_keys_path" ]] || fail "refusing symlink challenge credentials path"
    if [[ ! -e "$challenge_keys_path" ]]; then
        key_tmp="$(mktemp "${challenge_keys_path}.XXXXXX")"
        provider_secret="$(openssl rand -base64 32 | tr -d '\n')"
        cookie_secret="$(openssl rand -base64 32 | tr -d '\n')"
        printf '{"provider_secret":"%s","current":{"id":"k1","secret":"%s"},"previous":[]}\n' \
            "$provider_secret" "$cookie_secret" >"$key_tmp"
        chown root:root "$key_tmp"
        chmod 0600 "$key_tmp"
        mv -n "$key_tmp" "$challenge_keys_path"
        [[ ! -e "$key_tmp" ]] || rm -f "$key_tmp"
        echo "      Created private challenge keys at ${challenge_keys_path}"
    else
        [[ -f "$challenge_keys_path" && ! -L "$challenge_keys_path" ]] || fail "challenge credentials path is not a regular non-symlink file"
        chown root:root "$challenge_keys_path"
        chmod 0600 "$challenge_keys_path"
        echo "      Preserved existing challenge keys"
    fi
    install -o root -g root -m 0644 "${build_dir}/logban-challenge.service" "$challenge_unit_path"
    install -d -o root -g root -m 0755 "$soft_block_dropin_dir"
    install -o root -g root -m 0644 "${build_dir}/logban-soft-block.conf" "$soft_block_dropin_path"
fi

install -o root -g root -m 0644 "${build_dir}/config.security.example.json" "${config_dir}/config.security.example.json"

if ((install_web)); then
    if ! getent group "$web_group" >/dev/null; then
        groupadd --system "$web_group"
    fi
    if ! getent passwd "$web_user" >/dev/null; then
        useradd --system --gid "$web_group" --home-dir /var/lib/logban-web --shell /usr/sbin/nologin "$web_user"
    fi
    usermod -a -G "$service_group" "$web_user"
    if ((install_soft_block)); then
        usermod -a -G "$challenge_read_group" "$web_user"
    fi
    install -d -o "$web_user" -g "$web_group" -m 0700 "$web_state_dir"
fi

if [[ -n "$log_file_override" ]]; then
    printf 'LOGBAN_LOG_FILE=%s\n' "$log_file_override" >"${environment_path}.new"
    chown root:"$service_group" "${environment_path}.new"
    chmod 0640 "${environment_path}.new"
    mv -f "${environment_path}.new" "$environment_path"
elif [[ ! -e "$environment_path" ]]; then
    install -o root -g "$service_group" -m 0640 "${build_dir}/logban.env.example" "$environment_path"
fi

chown -R "$service_user":"$service_group" "$state_dir"
chmod 0770 "$state_dir"

configured_log="$log_file_override"
if [[ -z "$configured_log" && -r "$environment_path" ]]; then
    configured_log="$(sed -n 's/^[[:space:]]*LOGBAN_LOG_FILE[[:space:]]*=[[:space:]]*//p' "$environment_path" | tail -n 1)"
    configured_log="${configured_log%\"}"
    configured_log="${configured_log#\"}"
fi
if [[ -z "$configured_log" && -f "$config_path" ]]; then
    configured_log="$(sed -n 's/^[[:space:]]*"log_file"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$config_path" | head -n 1)"
fi
if [[ -n "$configured_log" && ! -d "$(dirname "$configured_log")" ]]; then
    fail "log directory does not exist: $(dirname "$configured_log")"
fi

echo "[4/7] Granting log access and preparing configuration"
if getent group adm >/dev/null; then
    usermod -a -G adm "$service_user"
fi
if [[ -n "$configured_log" ]]; then
    grant_nginx_log_access "$configured_log"
    for readable_path in "$(dirname "$configured_log")" "$configured_log"; do
        if [[ -e "$readable_path" ]]; then
            path_group="$(stat -c '%G' "$readable_path")"
            if [[ "$path_group" != "root" && "$path_group" != "$service_group" ]]; then
                usermod -a -G "$path_group" "$service_user"
            fi
        fi
    done
fi

# Match the service's supplementary groups only for the discovery process.
# runuser -G replaces the normal group list, so preserve existing log access.
journal_support=0
discovery_user=(runuser -u "$service_user")
if [[ "$log_source_help" == *allow-empty* ]]; then
    journal_support=1
    if getent group systemd-journal >/dev/null; then
        discovery_user+=(-g "$service_group" -G systemd-journal)
        for group in $(id -Gn "$service_user"); do
            if [[ "$group" != "$service_group" && "$group" != systemd-journal ]]; then
                discovery_user+=(-G "$group")
            fi
        done
    else
        # A missing supplementary group would prevent systemd starting the daemon.
        sed -i '/^SupplementaryGroups=systemd-journal$/d' "$unit_path"
    fi
    # Retire only the former LogBan helper units, never administrator replacements.
    old_socket=/etc/systemd/system/logban-ssh-journal.socket
    old_helper=/etc/systemd/system/logban-ssh-journal@.service
    if grep -qxF 'ListenStream=/run/logban-ssh-journal.sock' "$old_socket" 2>/dev/null &&
       grep -qxF 'ExecStart=/usr/local/bin/logban journal-ssh' "$old_helper" 2>/dev/null; then
        systemctl disable --now logban-ssh-journal.socket
        systemctl stop 'logban-ssh-journal@*.service'
        rm -f -- "$old_socket" "$old_helper"
        systemctl daemon-reload
    fi
fi

inventory=""
if [[ -e "$config_path" || -L "$config_path" ]]; then
    if [[ -z "$configured_log" && -d /var/log/nginx && -s "$config_path" ]]; then
        grant_nginx_logs_from_json "$config_path" config
    fi
    chown root:"$service_group" "$config_path"
    chmod 0640 "$config_path"
    echo "      Preserved existing ${config_path}"
else
    config_tmp="$(mktemp "${config_path}.XXXXXX")"
    config_source=""
    if [[ -n "$configured_log" ]]; then
        (( !auto_block )) || fail "--auto-block requires automatic source discovery"
        [[ -z "$ssh_log_file" ]] || fail "remove the existing LOGBAN_LOG_FILE override to use --ssh-log-file"
        printf '{"log_file":"%s","block_mode":"dry_run","block_tcp_ports":[80,443]}\n' "$(json_escape "$configured_log")" >"$config_tmp"
        config_source="the manually configured log"
    else
        discovery="${build_dir}/discover-nginx-domains.py"
        if [[ -f "$discovery" ]] && command -v python3 >/dev/null && command -v nginx >/dev/null; then
            echo "      Detecting Nginx logs"
            if inventory="$(python3 "$discovery" --with-logs)"; then
                grant_nginx_logs_from_json /dev/stdin inventory <<< "$inventory"
            else
                inventory=""
                echo "      [SKIP] Nginx detection failed. Check nginx -T or configure Nginx logs manually." >&2
            fi
        else
            echo "      Nginx log detection unavailable (requires Nginx, Python 3 and discovery support in the release)."
        fi
        if ((ssh_discovery)) || [[ -n "$inventory" ]]; then
            log_source_args=(--generate-config)
            if ((auto_block)); then
                log_source_args+=(--starter-action "$starter_action")
            fi
            if [[ -n "$ssh_log_file" ]]; then
                log_source_args+=(--ssh-log-file "$ssh_log_file")
            elif ((ssh_discovery)); then
                log_source_args+=(--discover-ssh)
                if ((journal_support)); then
                    log_source_args+=(--allow-empty --skip-invalid)
                fi
            fi
            echo "      Checking log access as ${service_user}"
            empty_inventory='{"log_sources":{}}'
            if printf '%s\n' "${inventory:-$empty_inventory}" |
                "${discovery_user[@]}" -- "$binary_path" log-sources "${log_source_args[@]}" >"$config_tmp"; then
                config_source="detected logs ($starter_action)"
            elif [[ -n "$ssh_log_file" ]]; then
                fail "could not prepare log sources with --ssh-log-file; check the paths, formats and permissions reported above"
            fi
        fi
        if [[ -z "$config_source" ]]; then
            if ((start_service)); then
                fail "could not prepare detected logs; check paths, formats and permissions above. Use --log-file PATH for a combined access log, --ssh-log-file PATH for a syslog file, or --no-start to configure sources manually"
            fi
            echo "      [SKIP] No usable detected configuration. Using the example; configure sources before starting." >&2
            install -m 0600 "${build_dir}/config.example.json" "$config_tmp"
            config_source="the example"
        fi
    fi
    chown root:"$service_group" "$config_tmp"
    chmod 0640 "$config_tmp"
    mv -nT -- "$config_tmp" "$config_path"
    if [[ -e "$config_tmp" ]]; then
        echo "      Preserved ${config_path} created by another process"
    else
        config_tmp=""
        echo "      Created ${config_path} from ${config_source}"
    fi
fi
if [[ ! -s "$config_path" ]]; then
    fail "${config_path} is empty; refusing to start with a broken preserved configuration. Restore it from a backup, then rerun the installer"
fi

if ((auto_nginx_captcha && auto_captcha)) && [[ -f "${build_dir}/discover-nginx-domains.py" ]] &&
    command -v nginx >/dev/null && systemctl is-active --quiet nginx.service; then
    provisioner="${build_dir}/discover-nginx-domains.py"
    if grep -Fq -- '--provision-captcha' "$provisioner"; then
        echo "      Preparing CAPTCHA for a supported HTTPS virtual host"
        if python3 "$provisioner" --provision-captcha "$config_path" \
            --logban "$binary_path" --service-user "$service_user"; then
            captcha_prepared=1
        else
            echo "      CAPTCHA checker installed; this Nginx layout needs site configuration." >&2
        fi
    fi
fi

if ((install_soft_block)) && [[ -f "${build_dir}/discover-nginx-domains.py" ]]; then
    install -d -o root -g root -m 0755 /usr/local/libexec/logban
    install -o root -g root -m 0644 "${build_dir}/discover-nginx-domains.py" /usr/local/libexec/logban/nginx-setup.py
fi

nginx_captcha_configured="$captcha_prepared"
if ((auto_nginx_captcha && !captcha_prepared)) && [[ -f "${build_dir}/discover-nginx-domains.py" ]] &&
    command -v nginx >/dev/null && systemctl is-active --quiet nginx.service &&
    python3 - "$config_path" <<'PYTHON'
import json, sys
with open(sys.argv[1], encoding="utf-8") as source:
    cfg = json.load(source)
sites = (cfg.get("soft_block") or {}).get("sites") or {}
raise SystemExit(0 if sites else 1)
PYTHON
then
    echo "      Connecting configured CAPTCHA sites to active Nginx"
    if python3 "${build_dir}/discover-nginx-domains.py" --connect-all \
        --logban-config "$config_path" --apply; then
        systemctl reload nginx.service
        nginx_captcha_configured=1
    else
        echo "      CAPTCHA sites remain configured but Nginx connection was not applied; inspect the installer output." >&2
    fi
fi
if ((auto_nginx_captcha && !nginx_captcha_configured)); then
    echo "      CAPTCHA Nginx integration needs manual setup. See docs/captcha.md." >&2
fi

if ((install_web)); then
    install -o root -g root -m 0644 "${build_dir}/logban-web.service" /etc/systemd/system/logban-web.service
    install -d -o "$web_user" -g "$web_group" -m 0700 /var/lib/logban-web
    # Only the daemon may atomically replace the config. The web process can
    # request validated whitelist edits through /run/logban/web.sock.
    chown "$service_user":root "$config_dir"
    chmod 0750 "$config_dir"
    chown "$service_user":"$service_group" "$config_path"
    chmod 0600 "$config_path"
	# Config edits are performed by the daemon via its restricted Unix socket.
	# Verify the daemon can create its atomic replacement before claiming that
	# the web UI is usable; a preserved directory can otherwise retain an old
	# root-owned mode and make every UI save fail at runtime.
	if ! runuser -u "$service_user" -- sh -c 'probe="$1/.logban-write-probe.$$"; (umask 077; : > "$probe") && rm -f -- "$probe"' sh "$config_dir"; then
		fail "${service_user} cannot atomically replace ${config_path}; check ownership and mode of ${config_dir}"
	fi
    echo "      Web enabled: rule and whitelist edits are isolated behind the daemon API"
fi

prepare_automatic_history_access() {
    local exec_start
    exec_start="$(systemctl show logban-web.service -p ExecStart --value)" ||
        fail "cannot read the web service command"
    if [[ "$exec_start" =~ [[:space:]]--history-(config|root|output-dir)([[:space:]]|=) ]]; then
        return
    fi
    ensure_dependencies python3 setfacl
    # Grant read access only to configured logs and their numeric rotations.
    # Leave operator-managed or symlinked directories under their owner's control.
    python3 - "$config_path" "$configured_log" "$web_user" <<'PYTHON'
import contextlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys

config, effective_log, web_user = sys.argv[1:]
with open(config, encoding="utf-8") as file:
    cfg = json.load(file)
sources = cfg.get("log_sources") or {}
paths = [effective_log or cfg.get("log_file")] if not sources else [
    source if isinstance(source, str) else source.get("path") or next(iter(source.get("paths") or []), None)
    for source in sources.values()
]

def access(flag, path):
    return subprocess.run(["runuser", "-u", web_user, "--", "test", flag, str(path)]).returncode == 0

def grant(fd, mode):
    # Apply the ACL to the opened inode, even if a pathname is replaced.
    subprocess.run(
        ["setfacl", "-m", f"u:{web_user}:{mode}", "--", f"/proc/self/fd/{fd}"],
        pass_fds=(fd,), check=True,
    )

def prepare(path):
    if not path.is_absolute() or ".." in path.parts or path.parent == pathlib.Path("/"):
        return
    directory = path.parent
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    with contextlib.ExitStack() as opened:
        fd = os.open("/", flags)
        opened.callback(os.close, fd)
        current = pathlib.Path("/")
        ancestors = [(current, fd)]
        for component in directory.parts[1:]:
            fd = os.open(component, flags, dir_fd=fd)
            opened.callback(os.close, fd)
            current /= component
            metadata = os.fstat(fd)
            if metadata.st_uid != 0 or metadata.st_mode & 0o002:
                return
            ancestors.append((current, fd))
        if os.fstat(fd).st_mode & 0o020:
            return

        for parent, parent_fd in ancestors:
            if not access("-x", parent):
                grant(parent_fd, "--x" if parent != directory else "r-x")
        if not access("-r", directory):
            grant(fd, "r-x")
        rotation = re.compile(re.escape(path.name) + r"\.[0-9]+(?:\.gz)?")
        for name in os.listdir(fd):
            if name != path.name and not rotation.fullmatch(name):
                continue
            try:
                entry = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    info = os.fstat(entry)
                    if stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not access("-r", directory / name):
                        grant(entry, "r--")
                finally:
                    os.close(entry)
            except (OSError, subprocess.CalledProcessError) as error:
                print(f"WARNING: could not prepare archive access for {directory / name}: {error}", file=sys.stderr)

for raw in set(filter(None, paths)):
    try:
        prepare(pathlib.Path(raw))
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"WARNING: could not prepare archive access for {raw}: {error}", file=sys.stderr)
PYTHON
}

prepare_web_history_directories() {
    local exec_start flag pattern path
    local -a directories=()
    exec_start="$(systemctl show logban-web.service -p ExecStart --value)" ||
        fail "cannot read the web service command"
    for flag in work-dir output-dir; do
        pattern="[[:space:]]--history-$flag([[:space:]]+|=)(/[A-Za-z0-9._/-]+)[[:space:]]"
        if [[ "$exec_start" =~ $pattern ]]; then
            path="${BASH_REMATCH[2]}"
            if ! runuser -u "$web_user" -- test -w "$path" ||
                ! runuser -u "$web_user" -- test -x "$path" ||
                { [[ -f "$path/history-jobs.json" ]] &&
                    ! runuser -u "$web_user" -- test -r "$path/history-jobs.json"; }; then
                directories+=("$path")
            fi
        fi
    done
    if ((${#directories[@]} == 0)); then
        return
    fi
    ensure_dependencies python3 setfacl
    python3 - "$service_user" "$web_user" "${directories[@]}" <<'PYTHON'
import contextlib
import os
import pathlib
import pwd
import stat
import subprocess
import sys

service_user, web_user, *directories = sys.argv[1:]
service_uids = {pwd.getpwnam(user).pw_uid for user in (service_user, web_user)}
trusted_uids = {0, *service_uids}
flags = os.O_DIRECTORY | os.O_NOFOLLOW

def grant(fd, mode):
    subprocess.run(
        ["setfacl", "-m", f"u:{web_user}:{mode}", "--", f"/proc/self/fd/{fd}"],
        pass_fds=(fd,), check=True,
    )

def prepare(directory):
    if not directory.is_absolute() or ".." in directory.parts or len(directory.parts) < 3:
        raise ValueError("expected an absolute, dedicated directory")
    with contextlib.ExitStack() as opened:
        fd = os.open("/", flags)
        opened.callback(os.close, fd)
        ancestors = []
        current = pathlib.Path("/")
        for component in directory.parts[1:]:
            current /= component
            fd = os.open(component, flags, dir_fd=fd)
            opened.callback(os.close, fd)
            metadata = os.fstat(fd)
            if metadata.st_uid not in trusted_uids or metadata.st_mode & 0o002:
                raise ValueError(f"{current} has an untrusted owner or is writable by everyone")
            if current != directory:
                ancestors.append((current, fd))
        metadata = os.fstat(fd)
        # Service-owned storage can be anywhere. For root-owned storage,
        # only grant write access within the system's application state tree.
        if metadata.st_uid not in service_uids and (
            pathlib.Path("/var/lib") not in directory.parents or metadata.st_mode & 0o007
        ):
            raise ValueError("root-owned directories must be private application state under /var/lib")
        for ancestor, ancestor_fd in ancestors:
            if subprocess.run(["runuser", "-u", web_user, "--", "test", "-x", str(ancestor)]).returncode:
                grant(ancestor_fd, "--x")
        grant(fd, "rwx")
        # A previous release may have created the state file as 0600 under the
        # daemon account. Grant only this known state file read/write access;
        # never follow links or broaden access to arbitrary result files.
        try:
            state_fd = os.open("history-jobs.json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
        except FileNotFoundError:
            return
        try:
            state_metadata = os.fstat(state_fd)
            if not stat.S_ISREG(state_metadata.st_mode) or state_metadata.st_nlink != 1:
                raise ValueError("history-jobs.json is not a single regular file")
            grant(state_fd, "rw-")
        finally:
            os.close(state_fd)

for raw in set(directories):
    try:
        prepare(pathlib.Path(raw))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"WARNING: could not prepare web historical directory {raw}: {error}", file=sys.stderr)
PYTHON
}

echo "[5/7] Reloading systemd"
systemctl daemon-reload
if ((install_web)); then
    prepare_web_history_directories
    prepare_automatic_history_access
fi

if ((migrate_from_nftables)); then
    "$binary_path" soft-block migrate-from-nftables \
        --config "$config_path" \
        --confirm-daemon-stopped
fi

if ((start_service == 0)); then
    echo "[6/7] Service start skipped (--no-start)"
    echo "[7/7] Installation complete"
    print_install_summary
    exit 0
fi

if [[ -n "$configured_log" ]]; then
    log_dir="$(dirname "$configured_log")"
    if ! runuser -u "$service_user" -- test -r "$log_dir" ||
        ! runuser -u "$service_user" -- test -x "$log_dir"; then
        fail "$service_user cannot watch $log_dir; grant the account read and search access on the directory and rerun the installer"
    fi
    if [[ ! -f "$configured_log" ]] || ! runuser -u "$service_user" -- test -r "$configured_log"; then
        fail "$service_user cannot read $configured_log; make sure the regular log file exists and grant the account read access before rerunning the installer"
    fi
fi

echo "[6/7] Enabling and restarting service"
systemctl enable "$service_name" >/dev/null
startup_since="$(date '+%Y-%m-%d %H:%M:%S')"
if ! systemctl restart "$service_name"; then
    service_start_failed "$service_name" "systemd could not start the daemon"
fi
# This daemon message is emitted after the configured log readers have been
# opened and subscribed to their parent directories.
wait_for_service "$service_name" "$startup_since" "service started"
monitor_user="$service_user"
if ((legacy_systemd)); then
    monitor_user=root
fi
runuser -u "$monitor_user" -- "$binary_path" monitor --once >/dev/null ||
    service_start_failed "$service_name" "the daemon started, but the SQLite monitor could not read its data"

if ((install_soft_block)); then
    systemctl enable "$challenge_service_name" >/dev/null
    if ! systemctl restart "$challenge_service_name"; then
        systemctl status "$challenge_service_name" --no-pager --full || true
        journalctl -u "$challenge_service_name" -n 30 --no-pager || true
        fail "challenge checker failed to start"
    fi
    systemctl is-active --quiet "$challenge_service_name" || fail "challenge checker is not active"
fi

if ((install_web)); then
    existing_users="$(runuser -u "$web_user" -- "$binary_path" user list)" || fail "cannot read web accounts"
    if [[ -z "$existing_users" ]]; then
        if [[ -t 0 && -t 1 ]]; then
            echo "Create the first web administrator: admin"
            echo "Set a private password when prompted; enter it twice."
            runuser -u "$web_user" -- "$binary_path" user add --role admin admin || fail "could not create web administrator"
            web_admin_created=1
        else
            web_admin_missing=1
        fi
    else
        echo "Preserved existing web users: ${web_users_db}"
    fi
    systemctl enable logban-web.service >/dev/null
    web_startup_since="$(date '+%Y-%m-%d %H:%M:%S')"
    systemctl restart logban-web.service || service_start_failed logban-web.service "systemd could not start the web interface"
    wait_for_service logban-web.service "$web_startup_since" "web interface started"
fi

wait_for_service "$service_name" "$startup_since" "service started"
echo
echo "[7/7] Installation verified"
register_installation "${build_dir}/discover-nginx-domains.py" "$configured_log" "$inventory"
print_install_summary
