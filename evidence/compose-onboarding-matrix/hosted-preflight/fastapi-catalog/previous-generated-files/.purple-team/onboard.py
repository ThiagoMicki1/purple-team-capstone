"""Onboard a reviewed image-based Compose application into a disposable lab."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import yaml


LAB = Path(".purple-team")
WORKFLOW = Path(".github/workflows/purple-team-compose.yml")
PROXY = "purple-proxy"
PROBE = "purple-probe"
NGINX = "docker.io/library/nginx@sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3"
PYTHON = "docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177"
IDS_IMAGE = "purple-team/offline-ids:v1-17914f353edfc958"
GATEWAY_MODE = "com.docker.network.bridge.gateway_mode_ipv4"
SERVICE_FIELDS = {"image", "platform", "command", "entrypoint", "environment", "depends_on",
                  "expose", "ports", "healthcheck", "volumes", "labels", "networks"}
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]*")
HEALTH_PATH = re.compile(r"/[A-Za-z0-9._~/-]*")
URL = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"]+")
CREDENTIAL = re.compile(r"PASSWORD|PASSWD|SECRET|TOKEN|CREDENTIAL|API_KEY|PRIVATE_KEY|ACCESS_KEY", re.I)
NEXT = {"live": "Review the isolated result before seeking separate routing approval.",
        "prelaunch": "Review the isolated result. Confirm launch before any live action.",
        "unknown": "Review the isolated result. Confirm status before any live action."}


class LabError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise LabError(message)


def call(*args, timeout=60, data=None, check=True):
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("COMPOSE_")}
    try:
        result = subprocess.run(args, input=data, capture_output=True, encoding="utf-8",
                                errors="replace", timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LabError(f"{args[0]} unavailable or timed out; check the local tooling and runner") from error
    if check and result.returncode:
        action = args[args.index("-f") + 2] if "compose" in args and "-f" in args else args[1]
        raise LabError(f"{args[0]} {action} failed (exit {result.returncode}); review the isolated configuration")
    return result


def plain(values, area):
    require(isinstance(values, dict) and all(isinstance(key, str) for key in values),
            f"{area} must be a mapping")
    return values


def within(path):
    resolved = path.resolve()
    require(resolved.is_relative_to(Path.cwd().resolve()) and not path.is_symlink(),
            "Use regular files inside the application checkout")
    return resolved


def digest(content):
    return hashlib.sha256(content.replace("\r\n", "\n").encode()).hexdigest()


def local_values(value, hosts, service):
    if isinstance(value, dict):
        for child in value.values():
            local_values(child, hosts, service)
    elif isinstance(value, list):
        for child in value:
            local_values(child, hosts, service)
    elif isinstance(value, str):
        require("${" not in value and "$$" not in value and
                not re.search(r"\$[A-Za-z_]", value),
                f"{service}: replace interpolation with reviewed lab literals")
        for match in URL.findall(value):
            parsed = urlsplit(match)
            require(parsed.hostname in hosts,
                    f"{service}: replace external URLs with declared local dependencies")
            require(parsed.password is None or re.fullmatch(r"purple-lab-[A-Za-z0-9_-]+", parsed.password),
                    f"{service}: use disposable purple-lab-* URL passwords")


def read_compose(path):
    raw = within(path).read_text(encoding="utf-8-sig")
    # The original is parsed as data and is never passed to Compose on the host.
    model = plain(yaml.safe_load(raw), "Compose file")
    require(set(model) <= {"name", "version", "services", "volumes", "networks"},
            "Use a standalone lab Compose input with services and disposable volumes; remove includes, external networks, secrets and configs")
    services = plain(model.get("services"), "Services")
    volumes = plain(model.get("volumes") or {}, "Volumes")
    networks = plain(model.get("networks") or {}, "Networks")
    require(all(value in (None, {}, {"internal": True}) for value in networks.values()),
            "Use simple project-scoped networks; remove external networks, driver overrides and custom names")
    require(services and not {PROXY, PROBE} & services.keys(), "Supply app services without reserved Purple Team service names")
    require(all(NAME.fullmatch(name) and value in ({}, None) for name, value in volumes.items()),
            "Use empty project-scoped volume declarations; remove named overrides, external volumes and drivers")
    dependencies = {}
    ports = {}
    for name, spec in services.items():
        require(NAME.fullmatch(name), "Use simple Compose service names")
        plain(spec, name)
        require(set(spec) <= SERVICE_FIELDS,
                f"{name}: use reviewed images and remove unsupported runtime settings such as host networking, build, bind mounts or env_file")
        require(isinstance(spec.get("image"), str) and bool(spec["image"]), f"{name}: supply a reviewed lab image")
        local_values(spec["image"], set(), name)
        attachments = spec.get("networks", [])
        require(isinstance(attachments, list) and all(isinstance(item, str) and item in networks for item in attachments),
                f"{name}: use simple named networks without aliases or static addresses")
        depends = spec.get("depends_on", [])
        require(isinstance(depends, (dict, list)) and all(isinstance(key, str) and key in services for key in depends),
                f"{name}: declare only dependencies in this Compose input")
        if isinstance(depends, dict):
            require(all(isinstance(config, dict) and set(config) == {"condition"} and
                        config["condition"] in ("service_started", "service_healthy", "service_completed_successfully")
                        for config in depends.values()), f"{name}: use standard dependency conditions")
        dependencies[name] = set(depends)
        hosts = {"localhost", "127.0.0.1", "::1", name.lower(), *[item.lower() for item in depends]}
        env = spec.get("environment", {})
        if isinstance(env, list):
            require(all(isinstance(entry, str) and "=" in entry for entry in env),
                    f"{name}: replace inherited environment variables with lab literals")
            env = dict(entry.split("=", 1) for entry in env)
        for key, value in plain(env, f"{name} environment").items():
            require(NAME.fullmatch(key) and isinstance(value, (str, int, float, bool)),
                    f"{name}: replace inherited environment variables with lab literals")
            if CREDENTIAL.search(key):
                require(re.fullmatch(r"purple-lab-[A-Za-z0-9_-]+", str(value)),
                        f"{name}: replace production credentials with disposable purple-lab-* values")
            if re.search(r"(?:^|_)(?:HOST|HOSTNAME|ENDPOINT|SERVER)$", key, re.I):
                host = urlsplit(str(value)).hostname if "://" in str(value) else str(value).split(":")[0].lower()
                require(host in hosts, f"{name}: replace external environment endpoints with declared local dependencies")
            if re.search(r"(?:^|_)(?:URL|DSN)$", key, re.I):
                require(urlsplit(str(value)).hostname in hosts,
                        f"{name}: use an explicit local dependency URL or DSN")
        for section in ("command", "entrypoint", "environment", "healthcheck"):
            local_values(spec.get(section), hosts, name)
        for mount in spec.get("volumes", []):
            require(isinstance(mount, str) and re.fullmatch(r"[A-Za-z0-9_-]+:/[^:\\]+(?::ro)?", mount)
                    and mount.split(":")[0] in volumes and "docker.sock" not in mount,
                    f"{name}: replace bind mounts and Docker socket mounts with disposable named volumes")
        exposed = {str(item).removesuffix("/tcp") for item in spec.get("expose", [])}
        for port in spec.get("ports", []):
            if isinstance(port, dict):
                host, target = port.get("host_ip"), str(port.get("target"))
                require(port.get("protocol", "tcp") == "tcp", f"{name}: use a TCP lab port")
            else:
                host, separator, rest = str(port).removesuffix("/tcp").rpartition(":")
                target = rest
                require(separator and ":" in host, f"{name}: remove public port publishing and use expose")
                host = host.rsplit(":", 1)[0].strip("[]")
            require(host in ("127.0.0.1", "::1"), f"{name}: remove public port publishing and use expose")
            exposed.add(target)
        require(all(re.fullmatch(r"[0-9]{1,5}", p) and 1 <= int(p) <= 65535 for p in exposed),
                f"{name}: use individual internal TCP ports")
        ports[name] = sorted(map(int, exposed))
        labels = spec.get("labels", {})
        if isinstance(labels, list):
            require(all(isinstance(label, str) and "=" in label for label in labels), f"{name}: use literal labels")
            labels = dict(label.split("=", 1) for label in labels)
        health = plain(labels, f"{name} labels").get("com.purple-team.http.health")
        if health is not None:
            require(isinstance(health, str) and HEALTH_PATH.fullmatch(health), f"{name}: use an ordinary relative health path")
        spec["labels"] = {} if health is None else {"com.purple-team.http.health": health}
    return services, volumes, dependencies, ports, digest(raw)


def discover(services, dependencies, ports, service, port, health, defensive):
    require(defensive is None or defensive in services, "Choose an existing one-shot defensive service")
    roots = [name for name in services if name != defensive and not any(name in deps for deps in dependencies.values())]
    candidates = [name for name in services if name != defensive and
                  (services[name]["labels"] or (ports[name] and name in roots))]
    candidates = candidates or roots
    if service is None and len(candidates) == 1:
        service = candidates[0]
    require(service is None or (service in services and service != defensive), "Choose the HTTP service with --service")
    if service:
        if port is None and len(ports[service]) == 1:
            port = ports[service][0]
        health = health or services[service]["labels"].get("com.purple-team.http.health")
        if health is None:
            test = (services[service].get("healthcheck") or {}).get("test", [])
            text = " ".join(test) if isinstance(test, list) else test
            paths = {path for url in URL.findall(text) if (uri := urlsplit(url)).scheme == "http"
                     and uri.hostname in ("localhost", "127.0.0.1", service)
                     and uri.port == port and (path := uri.path) and not uri.query and not uri.fragment}
            if len(paths) == 1:
                health = paths.pop()
    require(port is None or 1 <= port <= 65535, "Use an internal TCP port from 1 to 65535")
    require(health is None or (HEALTH_PATH.fullmatch(health) and "//" not in health
                               and not {".", ".."} & set(health.split("/"))),
            "Use a relative ordinary HTTP health path with no query, fragment or traversal")
    return {"service": service, "port": port, "health": health, "defensive_service": defensive,
            "candidates": candidates}


def dump(data):
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def ids_config(routes, test_route):
    if not routes:
        require(test_route is None, "Set --ids-route before --ids-test-route")
        return None
    require(all(isinstance(route, str) and HEALTH_PATH.fullmatch(route) and "//" not in route
                and not {".", ".."} & set(route.split("/")) for route in routes),
            "Use ordinary fixed paths for --ids-route")
    require(len(routes) == len(set(routes)), "Each --ids-route must be unique")
    require(test_route is None or test_route in routes,
            "--ids-test-route must name one configured --ids-route")
    return {"routes": routes, "test_route": test_route}


def ids_files(service, port, config):
    routes = config["routes"]
    mapping = "\n".join(
        f"    ~^GET:{re.escape(route)}$ {route};" for route in routes
    )
    nginx = f'''map "$request_method:$uri" $ids_route {{
    default "";
{mapping}
}}

map "$score_route:$status" $ids_failure {{
    default "";
    ~^/.*:502$ unavailable;
    ~^/.*:504$ timeout;
    ~^/.*:[45] unexpected_status;
}}

log_format ids_health escape=json
    '{{"event":"monitoring_health_alert","route":"$score_route",'
    '"model_version":null,"classification":[],"disposition":"forwarded",'
    '"reason":"$ids_failure"}}';

server {{
    listen 80;
    access_log off;
    error_log /dev/null;
    log_subrequest on;
    location / {{
        set $score_route $ids_route;
        mirror /__purple_ids_score;
        mirror_request_body off;
        proxy_pass http://{service}:{port};
    }}
    location = /__purple_ids_score {{
        internal;
        if ($score_route = "") {{ return 204; }}
        resolver 127.0.0.11 ipv6=off valid=1s;
        resolver_timeout 100ms;
        set $detector http://detector:9000;
        proxy_pass $detector/score;
        proxy_method GET;
        proxy_pass_request_headers off;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Purple-Route $score_route;
        proxy_connect_timeout 100ms;
        proxy_send_timeout 100ms;
        proxy_read_timeout 200ms;
        proxy_next_upstream off;
        access_log /dev/stdout ids_health if=$ids_failure;
    }}
}}
'''
    compose = {
        "services": {
            PROXY: {"depends_on": [service, "detector"],
                    "volumes": ["./nginx.ids.conf:/etc/nginx/conf.d/default.conf:ro"]},
            "detector": {
                "image": IDS_IMAGE,
                "platform": "linux/amd64",
                "command": ["serve"],
                "environment": {
                    "PURPLE_TEAM_IDS_ROUTES": json.dumps(routes, separators=(",", ":")),
                    "PURPLE_TEAM_IDS_INERT_ROUTE": config["test_route"] or "",
                },
                "healthcheck": {
                    "test": ["CMD", "python", "-c",
                             "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/ready', timeout=1).close()"],
                    "interval": "2s", "timeout": "2s", "retries": 10,
                },
                "dns": ["127.0.0.1"],
                "networks": ["edge"],
                "volumes": ["ids-state:/state"],
            },
        },
        "volumes": {"ids-state": {}},
    }
    files = {
        LAB / "compose.ids.json": dump(compose),
        LAB / "nginx.ids.conf": nginx,
    }
    if config["test_route"]:
        files[LAB / "compose.ids-test.json"] = dump({"services": {"detector": {"command": ["serve-inert"]}}})
    return files


def lab_files(source, status, discovered, services, volumes, source_hash, ids=None):
    service, port, health = (discovered[key] for key in ("service", "port", "health"))
    require(service and port and health, "Confirm missing or ambiguous details with the owner; pass --service, --port and --health")
    lab_services = {name: {**{k: v for k, v in spec.items() if k not in ("ports", "labels", "expose")},
                           "networks": ["origin"], "dns": ["127.0.0.1"]}
                    for name, spec in services.items()}
    lab_services[service]["image"] = f"${{PURPLE_TEAM_APP_IMAGE:-{lab_services[service]['image']}}}"
    lab_services[PROXY] = {"image": NGINX, "depends_on": [service], "networks": ["origin", "edge"],
                           "dns": ["127.0.0.1"], "volumes": ["./nginx.conf:/etc/nginx/conf.d/default.conf:ro"]}
    probe = """import http.client, sys, time
from pathlib import Path

assert all(line.split()[1] != '00000000' for line in Path('/proc/net/route').read_text().splitlines()[1:]), 'Edge gained a default route'
path = sys.argv[-1]
status = None
for _ in range(25):
    connection = http.client.HTTPConnection("purple-proxy", 80, timeout=1)
    try:
        connection.request("GET", path)
        status = connection.getresponse().status
        if 200 <= status < 300:
            break
    except (OSError, http.client.HTTPException):
        status = None
    finally:
        connection.close()
    time.sleep(1)
print(status if status is not None else 0)
sys.exit(0 if status is not None and 200 <= status < 300 else 1)
"""
    lab_services[PROBE] = {"image": PYTHON, "networks": ["edge"], "dns": ["127.0.0.1"],
                           "entrypoint": ["python", "-B", "-c", probe, health]}
    network = {"driver": "bridge", "internal": True, "enable_ipv6": False,
               "driver_opts": {GATEWAY_MODE: "isolated"}}
    manifest = {"compose": source, "compose_sha256": source_hash, "live_status": status, "next_action": NEXT[status],
                "ids": ids, **{key: value for key, value in discovered.items() if key != "candidates"}}
    files = {
        LAB / "onboarding.json": dump(manifest),
        LAB / "compose.json": dump({"services": lab_services, "volumes": volumes,
                                    "networks": {"origin": network, "edge": network}}).replace("$", "$$").replace(
                                        "$${PURPLE_TEAM_APP_IMAGE:-", "${PURPLE_TEAM_APP_IMAGE:-", 1),
        LAB / "nginx.conf": f"server {{\n    listen 80;\n    access_log off;\n    error_log /dev/null;\n"
                            f"    location / {{\n        proxy_pass http://{service}:{port};\n    }}\n}}\n",
        LAB / "lab.env": "# Compose must use reviewed lab literals.\n",
        LAB / "onboard.py": Path(__file__).read_text(encoding="utf-8"),
        WORKFLOW: """name: Purple Team Compose
on:
  push:
  pull_request:
permissions:
  contents: read
jobs:
  lab:
    runs-on: ubuntu-24.04
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - run: |
          python3 -m venv "${RUNNER_TEMP}/purple-team-venv"
          "${RUNNER_TEMP}/purple-team-venv/bin/python" -m pip install PyYAML==6.0.3
      - name: Build the checked-out app image
        run: |
          if test -f Dockerfile; then
            image="purple-team/onboarded-app:${GITHUB_SHA}"
            docker build --tag "$image" .
            image_id="$(docker image inspect --format '{{.Id}}' "$image")"
            printf 'PURPLE_TEAM_APP_IMAGE=%s\\nPURPLE_TEAM_EXPECTED_IMAGE_ID=%s\\n' "$image" "$image_id" >> "$GITHUB_ENV"
          fi
      - id: lab
        run: |
          report="$RUNNER_TEMP/purple-team.json"
          status=0
          "$RUNNER_TEMP/purple-team-venv/bin/python" -B .purple-team/onboard.py check > "$report" || status=$?
          if test -s "$report"; then echo "report=$report" >> "$GITHUB_OUTPUT"; fi
          exit "$status"
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        if: ${{ !cancelled() && steps.lab.outputs.report != '' }}
        with:
          name: purple-team-${{ github.sha }}
          path: ${{ steps.lab.outputs.report }}
          if-no-files-found: error
""",
    }
    if ids:
        files.update(ids_files(service, port, ids))
    return files


def install(files, write):
    for path, content in files.items():
        within(path)
        if path.exists():
            require(path.read_text(encoding="utf-8") == content, f"Review the conflicting managed file {path} before reinstalling")
        else:
            require(write, f"Missing managed file {path}; rerun installation")
    added = 0
    if write:
        for path, content in files.items():
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("x", encoding="utf-8", newline="\n") as file:
                    file.write(content)
                added += 1
    return added


def check(files, meta, revision, ids_enabled=False, ids_alert_test=False):
    require(not os.environ.get("DOCKER_HOST") and not os.environ.get("DOCKER_CONTEXT"),
            "Select a local Docker context without DOCKER_HOST or DOCKER_CONTEXT overrides")
    ids = meta.get("ids")
    require(not ids_enabled or ids, "Install with --ids-route before opting into IDS monitoring")
    require(not ids_alert_test or (ids_enabled and ids and ids.get("test_route")),
            "Install --ids-test-route and opt in with --ids before running the inert alert check")
    expected_image_id = os.environ.get("PURPLE_TEAM_EXPECTED_IMAGE_ID")
    require(expected_image_id is None or re.fullmatch(r"sha256:[0-9a-f]{64}", expected_image_id),
            "Expected app image ID is invalid")
    endpoint = json.loads(call("docker", "context", "inspect").stdout)[0]["Endpoints"]["docker"]["Host"]
    require(endpoint.startswith(("npipe://", "unix://")), "Use a local Docker Engine for the lab")
    version = call("docker", "info", "--format", "{{.OSType}} {{.ServerVersion}}").stdout.strip()
    require(re.match(r"linux (?:2[89]|[3-9][0-9])\.", version), "Use Linux Docker Engine 28 or newer")
    project = f"purple-{uuid4().hex[:12]}"
    compose = ("docker", "compose", "--env-file", str(LAB / "lab.env"), "-p", project,
               "-f", str(LAB / "compose.json"))
    if ids_enabled:
        compose += ("-f", str(LAB / "compose.ids.json"))
        if ids_alert_test:
            compose += ("-f", str(LAB / "compose.ids-test.json"))
    resolved = json.loads(call(*compose, "config", "--format", "json").stdout)
    expected = json.loads(files[LAB / "compose.json"])
    expected_services = set(expected["services"]) | ({"detector"} if ids_enabled else set())
    require(set(resolved["services"]) == expected_services and set(resolved["networks"]) == {"edge", "origin"}
            and all(net["internal"] and not net.get("enable_ipv6") and not net.get("external")
                    and net["driver"] == "bridge" and net["driver_opts"].get(GATEWAY_MODE) == "isolated"
                    for net in resolved["networks"].values()), "Resolved Compose topology failed isolation checks")
    for name, spec in resolved["services"].items():
        if name == "detector":
            mounts = spec.get("volumes", [])
            require(ids_enabled and spec["image"] == IDS_IMAGE and set(spec["networks"]) == {"edge"}
                    and spec.get("dns") == ["127.0.0.1"] and not spec.get("ports")
                    and not spec.get("build") and len(mounts) == 1
                    and mounts[0].get("type") == "volume" and mounts[0].get("source") == "ids-state"
                    and mounts[0].get("target") == "/state",
                    "Resolved detector service is not the isolated opt-in runtime")
            continue
        proxy_config = LAB / ("nginx.ids.conf" if ids_enabled and name == PROXY else "nginx.conf")
        require(set(spec["networks"]) == set(expected["services"][name]["networks"])
                and spec.get("dns") == ["127.0.0.1"]
                and not any(spec.get(field) for field in ("ports", "build", "network_mode", "privileged", "devices", "secrets"))
                and all((mount["type"] == "volume" and mount["source"] in expected["volumes"])
                        or (name == PROXY and mount["type"] == "bind" and mount["read_only"]
                            and Path(mount["source"]).samefile(proxy_config))
                        for mount in spec.get("volumes", [])), "Resolved services contain unsupported access")
    expected_volumes = set(expected["volumes"]) | ({"ids-state"} if ids_enabled else set())
    require(set(resolved.get("volumes") or {}) == expected_volumes and
            all(not cfg.get("external") and cfg["name"] == f"{project}_{name}"
                for name, cfg in (resolved.get("volumes") or {}).items()),
            "Resolved volume is not disposable")
    published = {"revision": revision, "compose_sha256": meta["compose_sha256"],
                 "live_status": meta["live_status"], "service": meta["service"], "port": meta["port"],
                 "health": meta["health"], "isolated_startup": False, "proxy_access": False,
                 "ci": "workflow_installed", "defensive_checks": "not_run" if meta["defensive_service"] else "not_provided",
                 "ci_checkout_verified": os.environ.get("GITHUB_ACTIONS") == "true",
                 "expected_image_id": expected_image_id, "image_id_verified": None,
                 "monitoring_readiness": "starting" if ids_enabled else "not_assessed",
                 "monitoring_mode": ("controlled_inert_test" if ids_alert_test else "offline_model")
                 if ids_enabled else "not_enabled",
                 "blocking_enabled": False, "blocking_readiness": "not_assessed",
                 "teardown": False}
    try:
        if ids_enabled:
            image = call("docker", "image", "inspect", "--format", "{{.Id}}", IDS_IMAGE, check=False)
            require(image.returncode == 0 and re.fullmatch(r"sha256:[0-9a-f]{64}", image.stdout.strip()),
                    "Build the pinned Purple Team IDS image from the trusted Capstone checkout first")
            published["detector_image_id"] = image.stdout.strip()
        call(*compose, "create", "--no-build", PROXY, timeout=150)
        for name in ("origin", "edge"):
            net = json.loads(call("docker", "network", "inspect", f"{project}_{name}").stdout)[0]
            require(net["Internal"] and not net["EnableIPv6"] and net["Driver"] == "bridge"
                    and net["Options"].get(GATEWAY_MODE) == "isolated", "Engine did not create an isolated bridge")
        published["isolated_bridges"] = ["origin", "edge"]
        call(*compose, "start", *( (PROXY, "detector") if ids_enabled else (PROXY,) ))
        published["isolated_startup"] = True
        if ids_enabled:
            require(wait_ids_ready(compose), "IDS detector did not become ready")
            published["monitoring_readiness"] = "ready"
        result, status = proxy_probe(compose)
        published["http_status"] = status
        require(result.returncode == 0 and 200 <= (published["http_status"] or 0) < 300,
                "Proxy health failed; check the internal bind address, port and health path")
        published["proxy_access"] = True
        origin = call(*compose, "ps", "-q", meta["service"]).stdout.strip()
        require(origin, "App container stopped after the health check")
        published["running_image_id"] = call("docker", "inspect", "--format", "{{.Image}}", origin).stdout.strip()
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", published["running_image_id"]),
                "Could not identify the running app image")
        if expected_image_id is not None:
            published["image_id_verified"] = published["running_image_id"] == expected_image_id
            require(published["image_id_verified"], "Running app image differs from the checked-out build")
        if meta["defensive_service"]:
            result = call(*compose, "run", "--rm", "-T", meta["defensive_service"], timeout=90, check=False)
            published["defensive_checks"] = "passed" if result.returncode == 0 else "failed"
            require(result.returncode == 0, "App-provided defensive check failed")
        if ids_alert_test:
            result, status = proxy_probe(compose, ids["test_route"])
            published["ids_test_http_status"] = status
            require(result.returncode == 0 and status == 200,
                    "Controlled IDS alert request changed ordinary app behavior")
            raw = call(*compose, "exec", "-T", "detector", "python", "-B", "/protection/ids.py", "list")
            incidents = json.loads(raw.stdout)
            matching = [row for row in incidents if row["status"] == "open"
                        and row["evidence"].get("source") == "inert_test"
                        and row["evidence"].get("route") == ids["test_route"]
                        and "sqli" in row["evidence"].get("classification", [])
                        and row["evidence"].get("disposition") == "monitor_only"]
            require(len(matching) == 1, "Controlled IDS alert did not create exactly one redacted incident")
            published["ids_incidents"] = incidents
            published["ids_alert"] = matching[0]["evidence"]
            incident_id = matching[0]["id"]

            call(*compose, "stop", "detector")
            result, status = proxy_probe(compose)
            require(result.returncode == 0 and status == 200,
                    "Detector outage changed ordinary app behavior")
            proxy_logs = call(*compose, "logs", "--no-log-prefix", PROXY).stdout
            health_alerts = []
            for line in proxy_logs.splitlines():
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if event.get("event") == "monitoring_health_alert":
                    health_alerts.append(event)
            outage_alert = next((event for event in health_alerts
                                 if event.get("route") == meta["health"]
                                 and event.get("reason") in ("unavailable", "timeout")), None)
            require(outage_alert is not None, "Detector outage did not emit a forwarded health alert")
            published["ids_outage"] = {"http_status": status, "health_alert": outage_alert}

            call(*compose, "start", "detector")
            require(wait_ids_ready(compose), "IDS detector did not recover readiness")
            result, status = proxy_probe(compose)
            require(result.returncode == 0 and status == 200,
                    "Ordinary app behavior did not recover after the IDS restart")
            after = json.loads(call(*compose, "exec", "-T", "detector", "python", "-B",
                                    "/protection/ids.py", "list").stdout)
            require(any(row["id"] == incident_id and row["status"] == "open" for row in after),
                    "IDS restart lost the open incident")
            published["ids_incidents_after_recovery"] = after
            published["ids_recovery"] = {"readiness": "ready", "http_status": status,
                                          "incident_persisted": True}
    except LabError as error:
        published["error"] = str(error)
    finally:
        try:
            call(*compose, "down", "--volumes", "--remove-orphans")
            label = f"label=com.docker.compose.project={project}"
            require(not any(call("docker", *command, "--filter", label).stdout.strip()
                            for command in (("ps", "-aq"), ("network", "ls", "-q"), ("volume", "ls", "-q"))),
                    "Temporary project resources remain")
            published["teardown"] = True
        except LabError as error:
            published["cleanup_error"] = str(error)
    published["passed"] = "error" not in published and published["teardown"]
    print(dump(published), end="")
    return 0 if published["passed"] else 1


def proxy_probe(compose, route=None):
    args = (*compose, "run", "--rm", "--no-deps", "-T", PROBE)
    if route:
        args += (route,)
    result = call(*args, timeout=90, check=False)
    status = int(result.stdout.strip()) if result.stdout.strip().isdigit() else None
    return result, status


def wait_ids_ready(compose):
    for _ in range(30):
        result = call(*compose, "exec", "-T", "detector", "python", "-c",
                      "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/ready', timeout=1).close()",
                      timeout=5, check=False)
        if result.returncode == 0:
            return True
        time.sleep(1)
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("inspect", "install"):
        sub = actions.add_parser(action)
        sub.add_argument("--compose", type=Path, required=True)
        sub.add_argument("--status", choices=("live", "prelaunch", "unknown"), required=True)
        sub.add_argument("--service")
        sub.add_argument("--port", type=int)
        sub.add_argument("--health")
        sub.add_argument("--defensive-service")
        sub.add_argument("--ids-route", action="append")
        sub.add_argument("--ids-test-route")
        if action == "install":
            sub.add_argument("--confirm-lab-inputs", action="store_true")
    check_parser = actions.add_parser("check")
    check_parser.add_argument("--ids", action="store_true")
    check_parser.add_argument("--ids-alert-test", action="store_true")
    args = parser.parse_args()
    ids_enabled = False
    ids_alert_test = False
    require(Path(call("git", "rev-parse", "--show-toplevel").stdout.strip()).samefile(Path.cwd()),
            "Run this command from the root of the application checkout")
    if args.action == "check":
        meta = json.loads(within(LAB / "onboarding.json").read_text(encoding="utf-8"))
        ids_enabled = args.ids
        ids_alert_test = args.ids_alert_test
        args = argparse.Namespace(action="check", compose=Path(meta["compose"]), status=meta["live_status"],
                                  service=meta["service"], port=meta["port"], health=meta["health"],
                                  defensive_service=meta["defensive_service"])
        ids = meta.get("ids")
        require(not ids_alert_test or ids_enabled,
                "Opt in with --ids before requesting the controlled alert check")
    else:
        ids = ids_config(args.ids_route, args.ids_test_route)
    source = within(args.compose).relative_to(Path.cwd().resolve()).as_posix()
    require(args.status in ("live", "prelaunch", "unknown"), "Record the owner’s live, prelaunch, or unknown answer")
    services, volumes, deps, ports, source_hash = read_compose(args.compose)
    found = discover(services, deps, ports, args.service, args.port, args.health, args.defensive_service)
    if args.action == "inspect":
        print(dump({"live_status": args.status, "next_action": NEXT[args.status], "ids": ids, **found}), end="")
        return 0
    files = lab_files(source, args.status, found, services, volumes, source_hash, ids)
    if args.action == "install":
        require(args.confirm_lab_inputs, "Confirm the images, startup commands, credentials and data are lab-only before installing")
        print(dump({"files_added": install(files, write=True), "live_status": args.status,
                    "next_action": NEXT[args.status], "ids": ids, **found}), end="")
        return 0
    install(files, write=False)
    revision = call("git", "rev-parse", "HEAD").stdout.strip()
    tracked = call("git", "show", f"HEAD:{source}", check=False)
    require(tracked.returncode == 0 and digest(tracked.stdout.removeprefix("\ufeff")) == source_hash,
            "Commit the reviewed source Compose input before running the revision-bound check")
    require(os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_SHA") == revision,
            "CI checkout differs from the expected workflow revision")
    return check(files, meta, revision, ids_enabled, ids_alert_test)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except LabError as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
    except (ValueError, OSError, TypeError, AttributeError, KeyError, RecursionError, yaml.YAMLError):
        # Parser errors can include credentials from unreviewed input.
        print("Invalid lab input; review the Compose and onboarding files", file=sys.stderr)
        sys.exit(1)
