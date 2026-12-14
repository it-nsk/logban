#!/usr/bin/env python3
"""Export Nginx server names and the paths of the files that declare them."""

import argparse
import fnmatch
import grp
import json
import os
import pwd
import shutil
import stat
import tempfile
import re
import shlex
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path


CONFIG_HEADER = re.compile(r"^# configuration file (/.+):$", re.MULTILINE)
TOKEN = re.compile(
    r"""\s+|\#[^\n]*|(?P<separator>[{};])|"""
    r"""(?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|"""
    r"""(?:\\.|\$\{[^}]*\}|[^\s{};\\])+)""",
    re.DOTALL,
)
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME = rf"{LABEL}(?:\.{LABEL})*"
DOMAIN = re.compile(rf"(?:(?:\*\.|\.){HOSTNAME}|{HOSTNAME}(?:\.\*)?)")
ESCAPES = {"t": "\t", "r": "\r", "n": "\n", '"': '"', "'": "'", "\\": "\\"}
LOCATION_BLOCKS = {"location", "if", "limit_except"}


@dataclass
class Directive:
    words: list
    raw_words: list
    children: list = None
    block_start: int = 0


def config_files(dump):
    headers = list(CONFIG_HEADER.finditer(dump))
    if not headers:
        raise ValueError("nginx -T did not return any configuration files")
    files = {}
    for index, header in enumerate(headers):
        end = headers[index + 1].start() if index + 1 < len(headers) else len(dump)
        files[header[1]] = dump[header.end() + 1:end]
    return files


def domain_configs(files):
    domains = defaultdict(set)
    for path, contents in files.items():
        directive = []
        for token in TOKEN.finditer(contents):
            value = token.group("value")
            if value is not None:
                if value.startswith(('"', "'")):
                    value = value[1:-1]
                directive.append(value)
                continue

            separator = token.group("separator")
            if separator is None:
                continue
            if separator == ";" and directive and directive[0] == "server_name":
                for value in directive[1:]:
                    name = value.lower().rstrip(".")
                    if DOMAIN.fullmatch(name):
                        domains[name].add(path)
            directive.clear()

    return {name: sorted(paths) for name, paths in sorted(domains.items())}


def parse_file(path, contents):
    blocks = [[]]
    words = []
    line = 1
    offset = 0
    for token in TOKEN.finditer(contents):
        line += contents.count("\n", offset, token.start())
        value = token["value"]
        separator = token["separator"]
        if value is not None:
            words.append(value)
        elif separator == "}":
            if words or len(blocks) == 1:
                raise ValueError(f"{path}:{line}: unexpected closing brace")
            blocks.pop()
        elif separator is not None:
            if not words:
                raise ValueError(f"{path}:{line}: missing directive")
            values = [unquote(word) for word in words]
            children = [] if separator == "{" else None
            blocks[-1].append(Directive(values, words, children, token.end() if children is not None else 0))
            if children is not None:
                blocks.append(children)
            words = []
        line += token[0].count("\n")
        offset = token.end()
    if words or len(blocks) != 1:
        raise ValueError(f"{path}:{line}: incomplete directive or block")
    return blocks[0]


def unquote(word):
    if word.startswith(('"', "'")):
        word = word[1:-1]
    return re.sub(r"\\(.)", lambda match: ESCAPES.get(match[1], match[0]), word, flags=re.S)


def glob_matches(path, pattern):
    parts = path.split("/")
    masks = pattern.split("/")
    return len(parts) == len(masks) and all(
        (not part.startswith(".") or mask.startswith("."))
        and fnmatch.fnmatchcase(part, mask)
        for part, mask in zip(parts, masks)
    )


def expanded(directives, files, config_dir, stack):
    for directive in directives:
        if directive.words[0] != "include":
            yield directive
            continue
        include = directive.words[1]
        pattern = os.path.normpath(os.path.join(config_dir, include))
        if any(char in include for char in "*?["):
            paths = sorted(path for path in files if glob_matches(path, pattern))
        elif pattern in files:
            paths = [pattern]
        else:
            raise ValueError(f"include missing from nginx -T output: {pattern}")
        for path in paths:
            if path in stack:
                raise ValueError(f"recursive include: {path}")
            yield from expanded(files[path], files, config_dir, (*stack, path))


def nginx_paths(binary, prefix):
    version = subprocess.run([binary, "-V"], check=True, capture_output=True, text=True)
    flags = {}
    for line in (version.stderr + "\n" + version.stdout).splitlines():
        if line.startswith("configure arguments:"):
            for argument in shlex.split(line.partition(":")[2]):
                name, _, value = argument.partition("=")
                flags[name] = value
    return (
        os.path.abspath(prefix or flags.get("--prefix") or "/usr/local/nginx"),
        flags.get("--http-log-path") or "logs/access.log",
        flags.get("--error-log-path") or "logs/error.log",
    )


def file_target(value, prefix, kind, format_name=None):
    if value.startswith("syslog:"):
        return None
    if kind == "error" and (value == "stderr" or value.startswith("memory:")):
        return None
    if kind != "error" and "$" in value:
        return None
    path = os.path.normpath(os.path.join(prefix, value))
    if os.path.normpath(path).startswith(("/dev/", "/proc/")):
        return None
    return path, (kind, format_name)


def effective_logs(directives, inherited, prefix):
    access = []
    errors = []
    access_off = False
    for directive in directives:
        name, *args = directive.words
        if name == "access_log":
            if args[0] == "off":
                access_off = True
            else:
                format_name = args[1] if len(args) > 1 else "combined"
                compressed = any(option.split("=", 1)[0] == "gzip" for option in args[2:])
                access.append(file_target(args[0], prefix, "gzip" if compressed else "access",
                                          format_name))
        elif name == "error_log":
            errors.append(file_target(args[0], prefix, "error"))
    return ([] if access_off else access or inherited[0], errors or inherited[1])


def inventory(contents, prefix, access_default, error_default):
    files = {os.path.normpath(path): parse_file(path, body) for path, body in contents.items()}
    root = next(iter(files))
    config_dir = os.path.dirname(root)

    def expand(directives):
        return list(expanded(directives, files, config_dir, ()))

    def collect(directives, inherited, paths):
        logs = effective_logs(directives, inherited, prefix)
        # Multiple access_log directives in the same scope duplicate requests.
        # Keep declaration order across include boundaries. A location can
        # override its parent, so make this choice per effective context.
        access = [target for target in logs[0] if target and target[1][0] == "access"]
        preferred = next((t for t in access if t[1][1] == "combined"), None)
        for target in ([preferred] if preferred else access[:1]) + logs[1]:
            if target is not None:
                path, encoding = target
                encodings[path].add(encoding)
                paths.add(path)
        for directive in directives:
            if directive.words[0] in LOCATION_BLOCKS and directive.children is not None:
                collect(expand(directive.children), logs, paths)

    defaults = ([file_target(access_default, prefix, "access", "combined")],
                [file_target(error_default, prefix, "error")])
    root_directives = expand(files[root])
    main_logs = effective_logs(root_directives, defaults, prefix)
    formats = {}
    domains = defaultdict(set)
    encodings = defaultdict(set)
    for http in root_directives:
        if http.words != ["http"] or http.children is None:
            continue
        http_directives = expand(http.children)
        http_logs = effective_logs(http_directives, main_logs, prefix)
        for directive in http_directives:
            if directive.words[0] == "log_format":
                formats[directive.words[1]] = " ".join(directive.raw_words) + ";"
            if directive.words != ["server"] or directive.children is None:
                continue
            children = expand(directive.children)
            paths = set()
            collect(children, http_logs, paths)
            for item in children:
                if item.words[0] != "server_name":
                    continue
                for raw_name in item.words[1:]:
                    name = raw_name.lower().rstrip(".")
                    if DOMAIN.fullmatch(name):
                        domains[name].update(paths)

    sources = {}
    for path, variants in sorted(encodings.items()):
        if len(variants) != 1:
            continue
        kind, name = next(iter(variants))
        if kind == "error":
            sources[path] = {"format": "nginx_error"}
        elif kind == "access" and name == "combined":
            sources[path] = {"format": "nginx_combined"}
        elif kind == "access" and name in formats:
            sources[path] = {"format": "nginx_custom", "log_format": formats[name]}

    # Do not attach a domain to a common error_log when building the
    # access map. Aliases and HTTP/HTTPS vhosts may share a physical log.
    access_map = {
        domain: sorted(path for path in paths if path in sources
                       and sources[path]["format"] != "nginx_error")
        for domain, paths in sorted(domains.items())
    }
    return {
        "domain_access_logs": access_map,
        "domains": {
            domain: sorted(paths.intersection(sources))
            for domain, paths in sorted(domains.items())
        },
        "log_sources": sources,
    }


CAPTCHA_SOURCE = "nginx_captcha"


def one(items, name):
    matches = [directive for directive in items if directive.words[0] == name]
    if len(matches) != 1:
        raise ValueError(f"automatic CAPTCHA expects exactly one {name} directive")
    return matches[0]


def check_context(items):
    unsafe = {"add_header", "add_header_inherit", "auth_request", "auth_basic",
              "error_page", "satisfy", "allow", "deny", "include", "log_subrequest"}
    for directive in items:
        if directive.words[0] in unsafe:
            raise ValueError(f"automatic CAPTCHA cannot preserve {directive.words[0]} in the selected context")


def captcha_locations(contents):
    root_path = next(iter(contents))
    files = {os.path.normpath(path): parse_file(path, body) for path, body in contents.items()}
    root = files[root_path]
    http = one(root, "http")
    http_items = list(expanded(http.children, files, os.path.dirname(root_path), ()))
    check_context(http_items)

    servers = []
    for path, directives in files.items():
        candidates = http.children if path == root_path else directives
        for server in candidates:
            if server.words == ["server"] and server in http_items and any(
                item.words[0] == "listen" and "ssl" in item.words[1:]
                for item in server.children
            ):
                servers.append((path, server))
    if len(servers) != 1:
        raise ValueError("automatic CAPTCHA expects one directly declared HTTPS virtual host")
    site_path, server = servers[0]
    check_context(server.children)
    hosts = one(server.children, "server_name").words[1:]
    if len(hosts) != 1 or not re.fullmatch(HOSTNAME, hosts[0]) or "." not in hosts[0]:
        raise ValueError("automatic CAPTCHA expects an exact HTTPS hostname")
    exact_home = [item for item in server.children if item.words == ["location", "=", "/"]]
    if len(exact_home) != 1:
        raise ValueError("automatic CAPTCHA requires one exact location = / for the homepage")
    location = exact_home[0]
    check_context(location.children)
    if any(
        item.children is not None for item in location.children
    ):
        raise ValueError("automatic CAPTCHA expects a plain exact homepage location")
    one(location.children, "proxy_pass")
    if any(item.words[0] == "proxy_intercept_errors" for item in location.children):
        raise ValueError("automatic CAPTCHA cannot merge proxy_intercept_errors")
    # Adding a server access_log shadows inherited http logs. Copy those
    # directives before adding the dedicated log and keep explicit location logs.
    http_logs = [item for item in http_items if item.words[0] == "access_log"]
    server_logs = [item for item in server.children if item.words[0] == "access_log"]
    location_logs = [item for item in location.children if item.words[0] == "access_log"]
    if not (server_logs or http_logs or location_logs):
        raise ValueError("automatic CAPTCHA needs explicit, enabled access logging")
    logs = server_logs + http_logs + location_logs
    if any(item.words[1] == "off" for item in logs):
        raise ValueError("automatic CAPTCHA expects enabled access logging")
    return root_path, http, site_path, server, location, hosts[0], server_logs or http_logs


def active_https_servers(contents, hostname):
    """Find directly declared HTTPS vhosts in the *active* nginx -T dump.

    Return all matches: selecting the first match can edit the wrong website.
    Includes inside a server need a full context-aware analysis and are rejected.
    """
    if not re.fullmatch(HOSTNAME, hostname):
        raise ValueError("expected an exact hostname")
    root_path = next(iter(contents))
    files = {os.path.normpath(path): parse_file(path, body) for path, body in contents.items()}
    http = one(files[root_path], "http")
    active = list(expanded(http.children, files, os.path.dirname(root_path), ()))
    matches = []
    for path, directives in files.items():
        candidates = http.children if path == root_path else directives
        for server in candidates:
            if server.words != ["server"] or not any(server is item for item in active):
                continue
            names = [name.lower().rstrip(".") for item in server.children
                     if item.words[0] == "server_name" for name in item.words[1:]]
            if hostname not in names:
                continue
            if any(item.words[0] == "listen" and "ssl" in item.words[1:] for item in server.children):
                matches.append((path, server))
    return matches


def connection_https_servers(contents, hostname, port=None):
    matches = active_https_servers(contents, hostname)
    if port is None and len(matches) <= 1:
        return matches
    port_pattern = re.compile(rf"(?:(?:\[[^]]+\]|[^:]+):)?0*{port or 443}")
    selected = [(path, server) for path, server in matches if any(
        directive.words[0] == "listen" and "ssl" in directive.words[2:]
        and not directive.words[1].startswith("unix:")
        and port_pattern.fullmatch(directive.words[1])
        for directive in server.children
    )]
    return selected if selected or port is not None else matches


def plan_existing_site(contents, hostname, snippets, site_id, source_id, log_path, https_port=None, protected_paths=None):
    """Prepare insertions for a directly declared, unambiguous HTTPS site.

    This function is deliberately read-only. Unsupported contexts must fail
    before a caller is allowed to write any configuration files.
    """
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", site_id) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", source_id):
        raise ValueError("invalid site or source ID")
    if not str(log_path).startswith("/") or any(c in str(log_path) for c in '\n\r"\\'):
        raise ValueError("unsafe CAPTCHA log path")
    # An omitted protected_paths means all eligible application locations.
    # Detection path_regex is evaluated by the daemon and does not constrain
    # where auth_request can safely be attached.
    matches = connection_https_servers(contents, hostname, https_port)
    if len(matches) != 1:
        port_note = f" on port {https_port}" if https_port is not None else ""
        raise ValueError(f"expected exactly one active HTTPS server for {hostname}{port_note}, found {len(matches)}")
    site_path, server = matches[0]
    server_include = str(snippets / "server-context.conf")
    check_context([item for item in server.children
                   if item.words != ["include", server_include]])
    root_path = next(iter(contents))
    files = {os.path.normpath(path): parse_file(path, body) for path, body in contents.items()}
    http = one(files[root_path], "http")
    http_items = list(expanded(http.children, files, os.path.dirname(root_path), ()))
    check_context(http_items)
    inherited = ([d for d in server.children if d.words[0] == "access_log"]
                 or [d for d in http_items if d.words[0] == "access_log"])
    locations = [item for item in server.children if item.words[0] == "location" and item.children is not None]
    if not locations:
        raise ValueError("no directly declared application locations")
    edits = defaultdict(list)
    for name in ("http-shared.conf", "http-site.conf"):
        include = str(snippets / name)
        if name == "http-shared.conf" and any(
            item.words == ["map", "$sent_http_x_logban_response_origin", "$logban_response_origin"]
            for item in http_items
        ):
            continue
        if not any(d.words == ["include", include] for d in http.children):
            edits[root_path].append((http.block_start, f'\n    include "{include}";'))
    if not any(item.words == ["include", server_include] for item in server.children):
        edits[site_path].append((server.block_start, f"\n    include {server_include};"))
    variable = ''.join(f'_{ord(c):02x}' if c in '_-' else c for c in site_id)
    selected_paths = set()
    exact_paths = set()
    prefix_paths = set()
    for expression in protected_paths or []:
        explicit_location = not (expression.startswith("^") or expression.endswith("$"))
        if explicit_location:
            if not re.fullmatch(r"/(?:[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)", expression):
                raise ValueError(f"--location {expression!r} is not a simple URL path")
            selected_paths.add(expression)
            prefix_paths.add(expression)
            continue
        if expression == "^/$":
            selected_paths.add("/")
            exact_paths.add("/")
            continue
        if expression.startswith("^") and not expression.endswith("$"):
            raise ValueError(f"CAPTCHA path rule {expression!r} is a prefix regex, not a literal URL path; use --location with the intended Nginx prefix")
        exact = re.fullmatch(r"\^(/(?:[A-Za-z0-9._~!$&'()*+,;=:@%/-]*))\$", expression)
        prefix = re.fullmatch(r"\^(/(?:[A-Za-z0-9._~!$&'()*+,;=:@%/-]*))", expression)
        if exact:
            selected_paths.add(exact.group(1))
            exact_paths.add(exact.group(1))
        elif prefix:
            selected_paths.add(prefix.group(1))
            prefix_paths.add(prefix.group(1))
        else:
            raise ValueError(f"CAPTCHA path rule {expression!r} cannot be mapped safely to an Nginx location; use --location with a simple URL path")
    selected = 0
    exact_locations = {item.words[-1] for item in locations
                       if len(item.words) >= 3 and item.words[1] == "="}
    # A front controller records internally redirected homepage requests in
    # its PHP location. A log in location = / would miss those requests.
    homepage_front_controller = None
    if "/" in exact_paths and "/" not in exact_locations:
        roots = [item for item in locations if item.words == ["location", "/"]]
        php = [item for item in locations if item.words == ["location", "~", r"^/index\.php(/|$)"]
               and any(child.words[0] == "fastcgi_pass" for child in item.children)
               and any(child.words == ["internal"] for child in item.children)]
        if len(roots) == 1 and len(php) == 1 and any(
            child.words[0] == "try_files" and any(word.startswith("/index.php") for word in child.words[1:])
            for child in roots[0].children
        ):
            homepage_front_controller = php[0]
    for location in locations:
        if any(item.words[0] == "location" for item in location.children):
            raise ValueError(f"nested location requires a context-aware connection plan: {site_path}")
        if any(item.words[0] in {"grpc_pass", "return"} for item in location.children):
            continue
        location_names = location.words[1:]
        is_static = bool(re.search(r"\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|map)(?:\$|\s|$)",
                                   " ".join(location_names), re.I))
        if is_static:
            continue
        is_exact_match = any(location.words[1:] == ["=", path] for path in exact_paths)
        is_prefix_match = any(
            location.words[1:] in [["^~", path], [path]]
            and path not in exact_paths
            and (path == "/" or path.endswith("/"))
            for path in prefix_paths
        )
        if selected_paths and not (is_exact_match or is_prefix_match or location is homepage_front_controller):
            if any(item.words[0] == "include" and len(item.words) == 2
                   and item.words[1].startswith(str(snippets) + "/")
                   and item.words[1].endswith("-location.conf")
                   for item in location.children) or any(
                       item.words[0] == "access_log" and len(item.words) > 1 and item.words[1] == str(log_path)
                       for item in location.children):
                raise ValueError(f"unselected location {location.words[-1]} still has CAPTCHA directives; remove them before applying the narrow plan")
            continue
        upstream = [d.words[0] for d in location.children if d.words[0] in
                    {"proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "memcached_pass"}]
        # CAPTCHA auth belongs only on locations that actually dispatch to an
        # application backend. Static roots, aliases and front-controller
        # try_files locations stay outside the protected set.
        if not upstream:
            continue
        if len(upstream) > 1:
            raise ValueError("location has ambiguous upstreams")
        kind = {"proxy_pass": "proxy", "fastcgi_pass": "fastcgi"}.get(upstream[0], "http")
        location_include = str(snippets / f"{kind}-location.conf")
        for item in location.children:
            if item.words[0] in {"uwsgi_intercept_errors", "scgi_intercept_errors"} and item.words[1:] == ["on"]:
                raise ValueError(f"cannot preserve application errors with {item.words[0]} on")
            if item.words[0] in {"auth_request", "auth_basic", "error_page", "satisfy", "allow", "deny", "add_header", "add_header_inherit"}:
                raise ValueError(f"cannot safely merge {item.words[0]} in application location")
            if item.words[0] == "include" and item.words[1] not in {"fastcgi_params", location_include}:
                raise ValueError("cannot safely inspect included application directives")
        insertion = ""
        if not any(item.words == ["include", location_include] for item in location.children):
            insertion += f"\n        include {location_include};"
        if insertion:
            edits[site_path].append((location.block_start, insertion))
        selected += 1
    if not selected:
        raise ValueError("no exact Nginx application location matches the CAPTCHA rule path; add an exact location or pass --location")
    edits.setdefault(site_path, [])
    return edits

def apply_location_plan(original, insertions, snippets):
    include_pattern = re.compile(r"(?m)^[ \t]*include[ \t]+" + re.escape(str(snippets)) +
                                 r"/(?:proxy|fastcgi|http)-location\.conf;[ \t]*(?:\n|$)")
    edits = []
    # Mask quoted text, comments and regex quantifiers before balancing braces;
    # Nginx location regexes commonly contain `{1,2}` which is not a block.
    scan = re.sub(r"\{[0-9]+(?:,[0-9]*)?\}", lambda m: " " * len(m.group(0)), original)
    scan = re.sub(r"(?m)#.*$|\"(?:\\.|[^\"])*\"|'(?:\\.|[^'])*'", lambda m: " " * len(m.group(0)), scan)
    for match in re.finditer(r"(?m)^\s*location\b[^\{]*\{", scan):
        depth, end = 1, match.end()
        while end < len(scan) and depth:
            if scan[end] == "{": depth += 1
            elif scan[end] == "}": depth -= 1
            end += 1
        body = original[match.end():end]
        if re.search(r"\b(?:proxy_pass|fastcgi_pass|uwsgi_pass|scgi_pass|memcached_pass)\b", body):
            continue
        edits.extend((item.start(), item.end(), "") for item in include_pattern.finditer(original, match.end(), end))
    edits.extend((offset, offset, insertion) for offset, insertion in insertions)
    candidate = original
    for start, end, replacement in sorted(edits, key=lambda item: item[0], reverse=True):
        candidate = candidate[:start] + replacement + candidate[end:]
    return candidate


def trusted_path(path):
    resolved = Path(path).resolve(strict=True)
    # Nginx configs are often owned by the operator's deployment user (for
    # example a symlink-free file under an application checkout).  Running
    # this helper through sudo is still safe when that is the invoking user's
    # file, provided it is not writable by other users.  Keep every parent
    # directory root-owned and reject world-writable targets.
    invoking_uid = int(os.environ.get("SUDO_UID", "-1"))
    for entry in (resolved, *resolved.parents):
        metadata = entry.stat()
        allowed_owner = metadata.st_uid == 0 or (entry == resolved and metadata.st_uid == invoking_uid)
        if not allowed_owner or metadata.st_mode & 0o002:
            raise ValueError(f"untrusted setup path: {entry}")
    return resolved


def root_config_file(path):
    resolved = trusted_path(path)
    if not resolved.is_file():
        raise ValueError(f"expected regular Nginx configuration: {resolved}")
    return resolved


def active_config_file(path):
    """Resolve a file reported by nginx -T and require a regular file.

    Distribution layouts commonly keep /etc/nginx/conf.d entries as symlinks
    into an application-owned tree. nginx -T is the source of truth here, so
    root ownership of every parent directory would reject valid installs.
    """
    resolved = Path(path).resolve(strict=True)
    if not resolved.is_file():
        raise ValueError(f"expected regular active Nginx configuration: {resolved}")
    return resolved


def atomic_text(path, body, original):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        stage = Path(output.name)
        try:
            os.fchown(output.fileno(), original.st_uid, original.st_gid)
            os.fchmod(output.fileno(), stat.S_IMODE(original.st_mode))
            output.write(body.encode("utf-8", "surrogateescape"))
            output.flush()
            os.fsync(output.fileno())
            os.replace(stage, path)
        finally:
            stage.unlink(missing_ok=True)


def captcha_edits(root_path, http, site_path, server, location, host, inherited_logs, snippets, log_path, source_id=CAPTCHA_SOURCE):
    edits = defaultdict(list)
    site_id = "quickstart"
    variable = "logban_quickstart_log"
    edits[root_path].append((http.block_start,
                             f"\n    map $host ${variable} {{ default 0; {host} 1; }}"
                             f"\n    include {snippets}/http-shared.conf;\n    include {snippets}/http-site.conf;"))
    edits[site_path].append((server.block_start, f"\n    include {snippets}/server-context.conf;"))
    edits[site_path].append((location.block_start,
                             "\n        include " + str(snippets / "proxy-location.conf") + ";"))
    return edits


def provision_captcha(contents, nginx, config, binary, service_user):
    root_path, http, site_path, server, location, host, inherited_logs = captcha_locations(contents)
    worker = one(parse_file(root_path, contents[root_path]), "user").words[1]
    config_stat = config.stat()
    if config.is_symlink() or config_stat.st_uid != 0 or not stat.S_ISREG(config_stat.st_mode):
        raise ValueError("automatic CAPTCHA expects the installer-created LogBan configuration")
    original_config = config.read_text()
    document = json.loads(original_config)
    sources = document.get("log_sources")
    if not sources or document.get("soft_block"):
        raise ValueError("automatic CAPTCHA needs an existing named backend source")
    source_id = next(iter(sources))
    source = sources[source_id]
    if not isinstance(source, dict) or source.get("format") != "nginx_custom" or "$logban_response_origin" not in source.get("log_format", ""):
        raise ValueError("automatic CAPTCHA requires an nginx_custom backend source containing $logban_response_origin")
    document["soft_block"] = {"cookie_ttl": "30m", "sites": {
        "quickstart": {"hosts": [host], "log_sources": [source_id]},
    }}
    document["engine"]["rules"].append({
        "id": "captcha-homepage", "action": "dry_run", "log_source": source_id,
        "path_regex": "^/$", "window": "5s", "threshold": 10, "group_by": "ip",
    })
    nginx_root = Path("/etc/nginx")
    if root_config_file(root_path) != nginx_root / "nginx.conf":
        raise ValueError("automatic CAPTCHA expects /etc/nginx/nginx.conf")
    snippets = nginx_root / "logban-quickstart"
    edits = captcha_edits(root_path, http, site_path, server, location, host, inherited_logs,
                          snippets, Path(source["path"]), source_id)
    originals = {}
    replacements = {}
    for raw_path, insertions in edits.items():
        path = root_config_file(raw_path)
        if nginx_root not in path.parents:
            raise ValueError(f"Nginx vhost is outside {nginx_root}: {path}")
        body = path.read_bytes().decode("utf-8", "surrogateescape")
        if body.rstrip("\n") != contents[raw_path].rstrip("\n") or path in originals:
            raise ValueError(f"Nginx configuration changed during discovery: {path}")
        originals[path] = (body, path.stat())
        for offset, text in sorted(insertions, reverse=True):
            body = body[:offset] + text + body[offset:]
        replacements[path] = body

    snippets.mkdir(mode=0o700)
    changed = []
    config_written = False
    nginx_restarted = False
    group_added = False
    try:
        stage = snippets / "staged.json"
        stage.write_text(json.dumps(document, indent=2) + "\n")
        subprocess.run([binary, "nginx-snippet", "--config", str(stage), "--site", "quickstart",
                        "--output", str(snippets), "--write"], check=True, stdout=subprocess.DEVNULL)
        stage.unlink()
        server_snippet = snippets / "server-context.conf"
        body = server_snippet.read_text()
        # A default vhost may receive requests with a different Host header.
        server_snippet.write_text(body.replace("    internal;", f"    internal;\n    if ($host != {host}) {{ return 204; }}", 1))
        for index, (path, (body, metadata)) in enumerate(originals.items()):
            backup = snippets / f"nginx-{index}.original"
            backup.write_bytes(body.encode("utf-8", "surrogateescape"))
            os.chmod(backup, 0o600)
            with (snippets / "backup-paths.txt").open("a") as manifest:
                print(f"{backup.name} {path}", file=manifest)
            if path.read_bytes() != body.encode("utf-8", "surrogateescape"):
                raise ValueError(f"Nginx configuration changed during provisioning: {path}")
            atomic_text(path, replacements[path], metadata)
            changed.append(path)
        subprocess.run([nginx, "-t"], check=True)
        primary_group = pwd.getpwnam(worker).pw_gid
        check_group = grp.getgrnam("logban-check").gr_gid
        if check_group not in os.getgrouplist(worker, primary_group):
            subprocess.run(["usermod", "-a", "-G", "logban-check", worker], check=True)
            group_added = True
        if config.read_text() != original_config:
            raise ValueError("LogBan configuration changed during provisioning")
        atomic_text(config, json.dumps(document, indent=2) + "\n", config_stat)
        config_written = True
        nginx_restarted = True
        subprocess.run(["systemctl", "restart", "nginx.service"], check=True)
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError):
        for path in reversed(changed):
            body, metadata = originals[path]
            atomic_text(path, body, metadata)
        if config_written:
            atomic_text(config, original_config, config_stat)
        if group_added:
            subprocess.run(["gpasswd", "-d", worker, "logban-check"], check=True, stdout=subprocess.DEVNULL)
        if nginx_restarted:
            subprocess.run(["systemctl", "restart", "nginx.service"], check=True)
        shutil.rmtree(snippets)
        raise
    print(f"CAPTCHA prepared for {host}; choose log source {source_id} in the rules UI.")

def connect_existing(files, command, args):
    site_id = args.connect_site
    with open(args.logban_config) as source:
        document = json.load(source)
    site = document["soft_block"]["sites"][site_id]
    hosts = [host for host in site["hosts"] if not host.startswith("*.")]
    sources = site["log_sources"]
    if len(hosts) != 1 or len(sources) != 1:
        raise ValueError("automatic connection requires one base hostname and one log source")
    snippets = Path(args.snippets)
    # Upgrades must follow the bundle already referenced by this site's
    # active server, including older installation directory conventions.
    matches = connection_https_servers(files, hosts[0], args.https_port)
    if len(matches) == 1:
        for directive in matches[0][1].children:
            if directive.words[0] != "include" or len(directive.words) != 2:
                continue
            included = directive.words[1]
            body = files.get(included, "")
            if Path(included).name == "server-context.conf" and body.startswith(
                f"# Include inside each matching HTTPS server block for site {site_id}.\n"
            ):
                snippets = Path(included).parent
                break
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(snippets)):
        raise ValueError("expected an absolute snippet directory without spaces")
    # Without an explicit --location, protect every eligible application
    # location in the matched HTTPS server. Rule path_regex remains the
    # detection scope; it must not prevent checker setup for arbitrary regexes.
    protected_paths = args.protected_paths
    edits = plan_existing_site(files, hosts[0], snippets, site_id, sources[0],
                               document["log_sources"][sources[0]]["path"], args.https_port,
                               protected_paths)
    changes = {}
    for raw_path, insertions in edits.items():
        path = root_config_file(raw_path) if args.apply else active_config_file(raw_path)
        original = path.read_bytes().decode("utf-8", "surrogateescape")
        if original.rstrip("\n") != files[raw_path].rstrip("\n") or path in changes:
            raise ValueError(f"configuration changed during discovery or is aliased: {path}")
        candidate = apply_location_plan(original, insertions, snippets)
        if candidate == original:
            continue
        changes[path] = (original, candidate, path.stat())
        print(f"{path}: {len(insertions)} insertion(s)")
    if not args.apply:
        return
    if os.geteuid() != 0:
        raise ValueError("--apply requires root")
    trusted_path(snippets.parent)
    snippets.mkdir(exist_ok=True, mode=0o755)
    if trusted_path(snippets) != snippets or not snippets.is_dir():
        raise ValueError("snippet directory must be a trusted directory")
    with tempfile.TemporaryDirectory(prefix="logban-snippets-") as directory:
        generated = Path(directory) / "bundle"
        subprocess.run([args.logban or "/usr/local/bin/logban", "nginx-snippet",
                        "--config", args.logban_config, "--site", site_id, "--output",
                        str(generated), "--write"], check=True)
        for source in generated.iterdir():
            path = snippets / source.name
            candidate = source.read_text().replace(str(generated), str(snippets))
            if path.exists() or path.is_symlink():
                if path.is_symlink() or not path.is_file():
                    raise ValueError(f"expected regular generated file: {path}")
                original = path.read_text()
                metadata = path.stat()
            else:
                original = None
                metadata = None
            changes[path] = (original, candidate, metadata)
    backup = Path(tempfile.mkdtemp(prefix="logban-nginx-", dir="/var/backups"))
    write_and_validate(changes, backup, [command[0], "-t", *command[2:]])
    print("Configuration validated. Reload Nginx to apply it.")


def write_and_validate(changes, backup, validation_command):
    changed = []
    try:
        for index, (path, (original, candidate, metadata)) in enumerate(changes.items()):
            if original is None:
                with path.open("x", encoding="utf-8") as output:
                    changed.append(path)
                    output.write(candidate)
                    output.flush()
                    os.fsync(output.fileno())
                path.chmod(0o644)
                continue
            saved = backup / f"{index}.original"
            saved.write_bytes(original.encode("utf-8", "surrogateescape"))
            print(f"Backup: {saved} -> {path}", flush=True)
            if path.is_symlink() or path.read_bytes() != original.encode("utf-8", "surrogateescape"):
                raise ValueError(f"configuration changed: {path}")
            atomic_text(path, candidate, metadata)
            changed.append(path)
        subprocess.run(validation_command, check=True, capture_output=True, text=True)
    except BaseException:
        for path in reversed(changed):
            original, _, metadata = changes[path]
            if original is None:
                path.unlink()
            else:
                atomic_text(path, original, metadata)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", default="nginx", help="path to the Nginx executable")
    parser.add_argument(
        "-c", "--config", help="use this Nginx configuration file (nginx -c)"
    )
    parser.add_argument("-p", "--prefix", help="use this Nginx prefix (nginx -p)")
    parser.add_argument("--provision-captcha", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--logban", help=argparse.SUPPRESS)
    parser.add_argument("--service-user", help=argparse.SUPPRESS)
    parser.add_argument("--with-logs", action="store_true", help="include HTTP log destinations")
    parser.add_argument("--connect-site", help="plan connection of an existing LogBan CAPTCHA site")
    parser.add_argument("--connect-all", action="store_true", help="connect all configured CAPTCHA sites")
    parser.add_argument("--logban-config", default="/etc/logban/config.json")
    parser.add_argument("--https-port", type=int, help="target TLS port for --connect-site")
    parser.add_argument("--location", action="append", dest="protected_paths",
                        help="explicit Nginx URL path to protect; repeat for more paths")
    parser.add_argument("--snippets", help="absolute directory for the site's generated snippets")
    parser.add_argument("--apply", action="store_true", help="write and validate the connection plan")
    parser.add_argument("output_file", nargs="?", type=Path, help="write JSON to this file")
    parser.add_argument("-o", "--output", type=Path, help="write JSON to this file")
    args = parser.parse_args()
    if args.connect_site and args.connect_all:
        parser.error("use only one of --connect-site and --connect-all")
    if args.connect_site and not args.snippets:
        parser.error("--connect-site requires --snippets")
    if args.https_port is not None and (not args.connect_site or not 1 <= args.https_port <= 65535):
        parser.error("--https-port requires --connect-site and a port from 1 to 65535")
    if args.output_file and args.output:
        parser.error("specify the output file either as an argument or with -o")
    output = args.output_file or args.output

    command = [args.nginx, "-T", "-e", "stderr"]
    if args.config:
        command.extend(["-c", args.config])
    if args.prefix:
        command.extend(["-p", args.prefix])

    try:
        # Older packaged Nginx rejects -e. Retry only that specific error,
        # preserving -c/-p and any actual configuration or permission failure.
        options = dict(check=True, capture_output=True, text=True, errors="surrogateescape")
        try:
            result = subprocess.run(command, **options)
        except subprocess.CalledProcessError as error:
            if 'invalid option: "e"' not in (error.stderr or ''):
                raise
            del command[2:4]
            result = subprocess.run(command, **options)
        files = config_files(result.stdout)
        if args.connect_all:
            with open(args.logban_config) as source:
                document = json.load(source)
            sites = document.get("soft_block", {}).get("sites", {})
            for index, site_id in enumerate(sites):
                # Each application may have rewritten nginx.conf. Plan the
                # next site against the validated files now on disk.
                if index and args.apply:
                    result = subprocess.run(command, check=True, capture_output=True,
                                            text=True, errors="surrogateescape")
                    files = config_files(result.stdout)
                args.connect_site = site_id
                args.snippets = f"/etc/nginx/snippets/logban-{site_id}"
                connect_existing(files, command, args)
            return 0
        if args.connect_site:
            connect_existing(files, command, args)
            return 0
        if args.provision_captcha:
            if args.config or args.prefix or not args.logban or not args.service_user:
                raise ValueError("automatic CAPTCHA requires stock Nginx paths and installer arguments")
            provision_captcha(files, args.nginx, args.provision_captcha, args.logban, args.service_user)
            return 0
        if args.with_logs:
            report = inventory(files, *nginx_paths(args.nginx, args.prefix))
            for line in result.stderr.splitlines():
                if "[warn]" in line:
                    print(line, file=sys.stderr)
            count = len(report["domains"])
        else:
            report = domain_configs(files)
            count = len(report)
        document = json.dumps(report, indent=2) + "\n"
        if output:
            output.write_text(document, encoding="utf-8")
            print(f"Saved {count} server name(s) to {output.absolute()}", file=sys.stderr)
        else:
            sys.stdout.write(document)
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or "").strip() or f"exit status {error.returncode}"
        print(f"{' '.join(error.cmd)} failed: {detail}", file=sys.stderr)
        return 1
    except (KeyError, OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
