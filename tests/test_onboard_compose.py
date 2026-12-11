"""Exercise Compose discovery and fail-closed installation without a Docker daemon."""

import contextlib
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab" / "protection"))
try:
    import fcntl
except ModuleNotFoundError:
    import types
    sys.modules["fcntl"] = types.SimpleNamespace(LOCK_EX=0, flock=lambda *_args: None)
import onboard_compose as onboard
import offline_profile_fixture
from sqli_router_runtime import FrozenSqliRouter
import ids as purple_ids


class OnboardingTest(unittest.TestCase):
    def setUp(self):
        repo = tempfile.TemporaryDirectory()
        self.addCleanup(repo.cleanup)
        previous = Path.cwd()
        os.chdir(repo.name)
        self.addCleanup(os.chdir, previous)
        subprocess.run(["git", "init", "-q"], check=True, capture_output=True)
        self.docker = patch.object(onboard, "check", side_effect=AssertionError("Unexpected lab startup"))
        self.check = self.docker.start()
        self.addCleanup(self.docker.stop)

    def compose(self, service=None, **extra):
        self.file = Path("compose.json")
        spec = {"image": "example:lab", "expose": ["80"],
                "labels": {"com.purple-team.http.health": "/ready"}}
        if service:
            spec.update(service)
        self.file.write_text(json.dumps({"services": {"web": spec}, **extra}), encoding="utf-8")

    def run_action(self, action, *args):
        flags = [] if action == "check" else ["--compose", str(self.file), "--status", "unknown"]
        with patch.object(sys, "argv", ["onboard", action, *flags, *args]), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(onboard.main(), 0)
        return json.loads(out.getvalue())

    def test_reject_unsafe_inputs_before_writes_or_startup(self):
        cases = [
            ("host networking", {"network_mode": "host"}, {}, "unsupported runtime"),
            ("socket mount", {"volumes": ["/var/run/docker.sock:/var/run/docker.sock"]}, {}, "Docker socket"),
            ("public port", {"ports": ["8080:80"]}, {}, "public port"),
            ("external volume", {}, {"volumes": {"db": {"external": True}}}, "external volumes"),
            ("external network", {}, {"networks": {"prod": {"external": True}}}, "external networks"),
            ("external dependency", {"environment": {"DATABASE_HOST": "example.invalid"}}, {}, "external environment"),
            ("credential", {"environment": {"DATABASE_PASSWORD": "secret-test-marker"}}, {}, "disposable"),
            ("ambient env", {"env_file": ".env"}, {}, "unsupported runtime"),
            ("remote include", {}, {"include": "https://example.invalid/compose.yaml"}, "standalone"),
            ("literal private URL", {"command": ["run", "https://example.invalid"]}, {}, "external URLs"),
        ]
        for label, service, top, error in cases:
            with self.subTest(label=label):
                self.compose(service, **top)
                with self.assertRaisesRegex(onboard.LabError, error) as raised:
                    self.run_action("install", "--confirm-lab-inputs")
                self.assertNotIn("secret-test-marker", str(raised.exception))
                self.assertFalse(onboard.LAB.exists())
        self.check.assert_not_called()

    def test_ambiguity_requires_confirmation(self):
        self.compose()
        model = json.loads(self.file.read_text())
        model["services"]["api"] = model["services"]["web"]
        self.file.write_text(json.dumps(model))
        self.assertIsNone(self.run_action("inspect")["service"])
        with self.assertRaisesRegex(onboard.LabError, "ambiguous"):
            self.run_action("install", "--confirm-lab-inputs")
        result = self.run_action("install", "--confirm-lab-inputs", "--service", "web")
        self.assertEqual(result["files_added"], 8)
        self.assertTrue((onboard.LAB / "input_profiles.py").is_file())

    def test_tampered_resolved_input_is_rejected(self):
        self.compose()
        before = self.file.read_bytes()
        self.assertEqual(self.run_action("install", "--confirm-lab-inputs")["files_added"], 8)
        self.assertTrue((onboard.LAB / "input_profiles.py").is_file())
        self.assertEqual(self.run_action("install", "--confirm-lab-inputs")["files_added"], 0)
        self.assertEqual(self.file.read_bytes(), before)
        generated = onboard.LAB / "compose.json"
        generated.write_text("{}")
        with self.assertRaisesRegex(onboard.LabError, "conflicting managed file"):
            self.run_action("check")
        self.check.assert_not_called()

    def test_discover_existing_local_health_command(self):
        self.compose({"labels": {}, "ports": ["127.0.0.1:8080:80"],
                      "healthcheck": {"test": ["CMD", "curl", "http://localhost:80/ready"]}})
        result = self.run_action("inspect")
        self.assertEqual((result["service"], result["port"], result["health"]), ("web", 80, "/ready"))

    def test_inspect_returns_scoped_coverage_before_install(self):
        self.compose()
        result = self.run_action("inspect", "--ids-route", "/ready")
        self.assertEqual(result["environment"], "isolated-lab")
        self.assertEqual(result["app_id"], f"web-{result['compose_sha256'][:16]}")
        self.assertEqual(result["coverage"]["categories"]["sqli"]["status"], "configured")
        self.assertEqual(result["coverage"]["categories"]["unsafe_deserialization"]["status"], "unsupported")
        route = result["coverage"]["per_route"][0]
        self.assertEqual(route["route"], "/ready")
        self.assertEqual(route["inspectable"], ["method", "path"])
        self.assertIn("approved decoded query, path, form, JSON, or socket value",
                      route["needs_app_integration"][0])

    def test_url_first_owner_challenge_is_scoped_and_redacted(self):
        self.compose()
        token = "a" * 48
        challenge = Path("owner-token.txt")
        challenge.write_text(token, encoding="ascii")
        configured = onboard.owner_url_config(
            "http://web:80", "/.well-known/purple-team/verify.txt", challenge, "web", 80)
        self.assertEqual(configured["app_url"], "http://web:80")
        self.assertEqual(configured["ownership_verification"], {
            "path": "/.well-known/purple-team/verify.txt",
            "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
            "token_bytes": 48,
        })
        self.assertNotIn(token, json.dumps(configured))
        services, volumes, dependencies, ports, source_hash = onboard.read_compose(self.file)
        found = onboard.discover(services, dependencies, ports, None, None, None, None)
        files = onboard.lab_files("compose.json", "prelaunch", found, services, volumes,
                                  source_hash, owner_url=configured)
        manifest = json.loads(files[onboard.LAB / "onboarding.json"])
        self.assertEqual(manifest["app_url"], "http://web:80")
        self.assertEqual(manifest["ownership_verification"]["token_sha256"],
                         hashlib.sha256(token.encode()).hexdigest())
        self.assertNotIn(token, json.dumps(manifest))
        self.assertIn("proxy_pass http://web:80", files[onboard.LAB / "nginx.conf"])

    def test_url_first_owner_challenge_rejects_external_and_incomplete_targets(self):
        self.compose()
        token = Path("owner-token.txt")
        token.write_text("b" * 48, encoding="ascii")
        with self.assertRaisesRegex(onboard.LabError, "discovered Compose service"):
            onboard.owner_url_config("https://example.com", "/.well-known/purple-team/x", token, "web", 80)
        with self.assertRaisesRegex(onboard.LabError, "together"):
            onboard.owner_url_config("http://web:80", None, token, "web", 80)
        with self.assertRaisesRegex(onboard.LabError, "challenge path"):
            onboard.owner_url_config("http://web:80", "/health", token, "web", 80)
        token.write_text("short", encoding="ascii")
        with self.assertRaisesRegex(onboard.LabError, "random ownership token"):
            onboard.owner_url_config("http://web:80", "/.well-known/purple-team/x", token, "web", 80)

    def test_catalog_route_and_expected_content_are_validated(self):
        self.compose()
        result = self.run_action("inspect", "--catalog-route", "/api/products",
                                 "--catalog-contains", "Notebook", "--catalog-contains", "Desk Lamp")
        self.assertEqual(result["catalog_route"], "/api/products")
        self.assertEqual(result["catalog_contains"], ["Notebook", "Desk Lamp"])
        for route in ("https://example.invalid/products", "//example.invalid/products",
                      "/../private", "/api/%2e%2e/private", "/api#fragment"):
            with self.subTest(route=route), self.assertRaises(onboard.LabError):
                self.run_action("inspect", "--catalog-route", route, "--catalog-contains", "Notebook")
        with self.assertRaisesRegex(onboard.LabError, "short, inert"):
            self.run_action("inspect", "--catalog-route", "/api/products", "--catalog-contains", "line\nbreak")
        self.check.assert_not_called()

    def test_ids_routes_are_fixed_and_alert_route_is_allowlisted(self):
        self.assertEqual(onboard.ids_config(["/health", "/api/products"], "/health"),
                         {"routes": ["/health", "/api/products"], "test_route": "/health", "profile": None})
        for routes, test_route in ((["/health?token=x"], None), (["/../private"], None),
                                   (["/health", "/health"], None), (["/health"], "/other")):
            with self.subTest(routes=routes, test_route=test_route):
                with self.assertRaises(onboard.LabError):
                    onboard.ids_config(routes, test_route)

    def test_shared_http_input_profile_contract_covers_all_supported_locations(self):
        profiles = onboard.parse_config(json.dumps({"schema_version": 1, "profiles": [
            {"id": "query-q", "method": "GET", "route": "/search", "field": "q",
             "input_type": "query", "detector": "sqli"},
            {"id": "path-user", "method": "GET", "route": "/users/{username}", "field": "username",
             "input_type": "path", "detector": "sqli"},
            {"id": "json-title", "method": "POST", "route": "/posts", "field": "title",
             "input_type": "json", "detector": "sqli"},
            {"id": "form-query", "method": "POST", "route": "/lookup", "field": "q",
             "input_type": "form", "detector": "sqli"},
        ]}))
        rows = {row["id"]: row for row in profiles}
        query = onboard.extract_value(rows["query-q"], "GET", "/search?q=caf%C3%A9+cr%C3%A8me", "", "")
        path = onboard.extract_value(rows["path-user"], "GET", "/users/Zo%C3%AB01", "", "")
        body = onboard.extract_value(rows["json-title"], "POST", "/posts", "application/json",
                                     '{"title":"café","other":"ignored"}')
        form = onboard.extract_value(rows["form-query"], "POST", "/lookup", "application/x-www-form-urlencoded",
                                     "q=O%27Brien&other=ignored")
        self.assertEqual(query["value"], "café crème")
        self.assertEqual(path["value"], "Zoë01")
        self.assertEqual(body["value"], "café")
        self.assertEqual(form["value"], "O'Brien")
        self.assertEqual(body["model_body"], '{"title": "café"}')
        self.assertEqual(form["model_body"], "q=O%27Brien")
        self.assertEqual(onboard.extract_value(rows["form-query"], "POST", "/lookup", "application/x-www-form-urlencoded",
                                               "q=one&q=two")["reason"], "repeated")
        self.assertEqual(onboard.extract_value(rows["form-query"], "POST", "/lookup", "application/x-www-form-urlencoded",
                                               "q=")["reason"], "empty")
        self.assertEqual(onboard.extract_value(rows["form-query"], "POST", "/lookup", "application/json",
                                               '{"q":"ordinary"}') ["reason"], "unsupported")
        capped = onboard.extract_value(rows["form-query"], "POST", "/lookup", "application/x-www-form-urlencoded",
                                       "q=" + "a" * 2050)
        self.assertEqual((capped["input_bytes"], capped["truncated"]), (2048, True))
        self.assertTrue(onboard.extract_value(rows["path-user"], "GET", "/users/%2F", "", "")["no_score"])
        normalized = onboard.public_config(profiles)
        self.assertEqual(normalized["schema_version"], 1)
        self.assertEqual(len(normalized["profiles"]), 4)
        for invalid in (
            {"schema_version": 1, "profiles": [{"id": "bad", "method": "GET", "route": "/x",
                                                  "field": "q", "input_type": "cookie", "detector": "sqli"}]},
            {"schema_version": 1, "profiles": [{"id": "bad", "method": "GET", "route": "/x?token=x",
                                                  "field": "q", "input_type": "query", "detector": "sqli"}]},
        ):
            with self.assertRaises(onboard.ProfileError):
                onboard.parse_config(json.dumps(invalid))

    def test_configured_profile_installs_read_only_signed_handoff_for_shared_apps(self):
        self.compose({"environment": {"SAFE_MODE": "1"}})
        services, volumes, dependencies, ports, source_hash = onboard.read_compose(self.file)
        found = onboard.discover(services, dependencies, ports, None, None, None, None)
        config = json.loads((Path(__file__).parent / "compose-onboarding" / "shared" /
                             "form-search-profiles.json").read_text(encoding="utf-8"))
        ids = onboard.ids_config(None, None, input_profiles=config)
        files = onboard.lab_files("compose.json", "prelaunch", found, services, volumes,
                                  source_hash, ids)
        manifest = json.loads(files[onboard.LAB / "onboarding.json"])
        overlay = json.loads(files[onboard.LAB / "compose.ids.json"])
        self.assertEqual(manifest["app_profile"], "configured-inputs")
        self.assertEqual(manifest["coverage"]["categories"]["sqli"]["status"], "configured")
        self.assertEqual(manifest["coverage"]["input_profiles"]["schema_version"], 1)
        self.assertIn(onboard.LAB / "input-profiles.json", files)
        self.assertIn(onboard.INPUT_PROFILE_RUNTIME_FILE, files)
        self.assertIn(onboard.INPUT_PROBE_FILE, files)
        self.assertEqual(overlay["services"]["detector"]["command"], ["serve-configured-profiles"])
        self.assertEqual(overlay["services"]["detector"]["image"], onboard.CONFIGURED_PROFILE_IDS_IMAGE)
        self.assertEqual(set(overlay["services"]["detector"]["networks"]), {"edge", "app-events"})
        self.assertEqual(overlay["services"]["web"]["environment"]["SAFE_MODE"], "1")
        self.assertEqual(overlay["services"]["web"]["logging"], {"driver": "none"})
        self.assertTrue(overlay["services"]["web"]["volumes"][-1]["read_only"])
        self.assertEqual(set(overlay["services"][onboard.INPUT_PROFILE_PROBE]["networks"]), {"edge"})
        self.assertNotIn("PURPLE_TEAM_EVENT_SECRET", json.loads(
            files[onboard.LAB / "compose.json"])["services"]["web"].get("environment", {}))

    def test_vampi_and_wordpress_profiles_pin_the_verified_sqliroutes(self):
        self.assertEqual(onboard.ids_config([], None, "vampi"),
                         {"routes": ["/users/v1/"], "test_route": None, "profile": "vampi"})
        self.assertEqual(onboard.ids_config([], None, "wordpress"),
                         {"routes": ["/wp-json/wp/v2/posts"], "test_route": None, "profile": "wordpress"})
        for profile, route in (("vampi", "/users/v1/"), ("wordpress", "/wp-json/wp/v2/posts")):
            with self.subTest(profile=profile), self.assertRaisesRegex(onboard.LabError, "requires its verified SQLi route"):
                onboard.ids_config(["/health"], None, profile)
            files = onboard.ids_files("web", 80, onboard.ids_config([], None, profile),
                                      "test-app", "isolated-lab", "test-image")
            config = json.loads(files[onboard.LAB / "compose.ids.json"])
            self.assertEqual(config["services"]["detector"]["command"], ["serve-sqli-profiles"])
            self.assertEqual(config["services"]["detector"]["image"], onboard.SQLI_PROFILE_IDS_IMAGE)
            self.assertIn(route, files[onboard.LAB / "nginx.ids.conf"])
            if profile == "vampi":
                self.assertIn("X-Purple-Request-Target $request_uri", files[onboard.LAB / "nginx.ids.conf"])
        wp_files = onboard.ids_files("web", 80, onboard.ids_config([], None, "wordpress"),
                                     "wp-test", "isolated-lab", onboard.WORDPRESS_APP_IMAGE)
        self.assertIn("/score-json", onboard.WORDPRESS_PROFILE_PLUGIN)
        self.assertIn("wordpress_json_title", onboard.WORDPRESS_PROFILE_PLUGIN)
        wp_overlay = json.loads(wp_files[onboard.LAB / "compose.ids.json"])
        self.assertIn("PURPLE_TEAM_EVENT_SECRET", wp_overlay["services"]["web"]["environment"])
        self.assertEqual(wp_overlay["services"]["web"]["environment"]["WP_ENVIRONMENT_TYPE"], "local")
        self.assertIn("app-events", wp_overlay["services"]["web"]["networks"])
        self.assertTrue(wp_overlay["services"]["web"]["volumes"][0]["read_only"])
        self.assertEqual(wp_overlay["services"]["web"]["volumes"][0]["target"],
                         "/var/www/html/wp-content/mu-plugins/purple-team-profile-input.php")
        initializer = wp_overlay["services"][onboard.WORDPRESS_PROFILE_INIT]
        self.assertEqual(initializer["image"], onboard.WORDPRESS_APP_IMAGE)
        self.assertEqual(initializer["volumes"], ["wordpress-files:/var/www/html"])
        self.assertEqual(initializer["entrypoint"], ["sh", "-c"])
        self.assertEqual(initializer["networks"], ["origin"])
        self.assertIn("purple-team-profile-input.php", initializer["command"][0])
        self.assertIn(onboard.LAB / "wordpress-profile-input.php", wp_files)
        self.assertIn("title_long", onboard.WORDPRESS_PROFILE_PROBE)
        self.assertIn("body_over_limit", onboard.WORDPRESS_PROFILE_PROBE)

    def test_wordpress_handoff_checks_title_cap_fallback_and_oversize_skip(self):
        cases = ["title_present", "title_long", "title_empty", "title_missing", "body_over_limit"]
        probe = {"status": "PASS", "profile": "wordpress_json_title",
                 "cases": [{"case": name, "http_status": 201,
                            **({"correlation_id": f"{index + 1:032x}"} if name != "body_over_limit"
                               else {"no_scoring_receipt": True})}
                           for index, name in enumerate(cases)],
                 "drafts_created": 5, "drafts_removed": 5}
        events = []
        expected = {"title_present": ("B", 35), "title_long": ("B", 2048),
                    "title_empty": ("A", 0), "title_missing": ("A", 0)}
        for index, name in enumerate(cases[:-1]):
            selected, input_bytes = expected[name]
            model = onboard.SQLI_ROUTER_IDENTITY["models"][selected]
            events.append({"input_profile": "wordpress_json_title", "correlation_id": f"{index + 1:032x}",
                           "route": "/wp-json/wp/v2/posts", "selected_model": selected,
                           "model_version": model["version"], "models_scored": 1,
                           "input_bytes": input_bytes, "threshold": model["threshold"],
                           "source": "offline_model", "disposition": "monitor_only", "classification": []})
        result = onboard.verify_cross_app_handoff("wordpress", probe, events)
        by_case = {item["case"]: item for item in result["decisions"]}
        self.assertEqual(by_case["title_long"]["input_bytes"], 2048)
        self.assertEqual(by_case["title_empty"]["selected_model"], "A")
        self.assertEqual(by_case["body_over_limit"]["models_scored"], 0)
        with self.assertRaisesRegex(onboard.LabError, "unexpected number"):
            onboard.verify_cross_app_handoff("wordpress", probe, events + [events[0]])

    def test_cross_app_profile_managed_files_roll_back_including_wordpress_hook(self):
        for profile in ("vampi", "wordpress"):
            with self.subTest(profile=profile):
                if onboard.LAB.exists():
                    onboard.rollback()
                files = onboard.ids_files("web", 80, onboard.ids_config([], None, profile),
                                          "test-app", "isolated-lab", "test-image")
                self.assertIn(onboard.LAB / "offline_profile_fixture.py", files)
                self.assertEqual(files[onboard.LAB / "offline_profile_fixture.py"],
                                 onboard.OFFLINE_PROFILE_FIXTURE_SOURCE.read_text(encoding="utf-8"))
                self.assertGreater(onboard.install(files, write=True), 0)
                result = onboard.rollback()
                self.assertIn(".purple-team/install-record.json", result["removed"])
                self.assertIn(".purple-team/offline_profile_fixture.py", result["removed"])
                self.assertFalse(onboard.LAB.exists())
                self.assertFalse((onboard.LAB / "wordpress-mu-plugins").exists())

    def test_vampi_runtime_extracts_one_real_path_segment(self):
        router = object.__new__(FrozenSqliRouter)
        self.assertEqual(router._value("vampi_username_path", "", "/users/v1/name%31"), "name1")
        self.assertEqual(router._value("vampi_username_path", "", "/users/v1/Zo%C3%AB01"), "Zoë01")
        self.assertEqual(router._value("vampi_username_path", "", "/users/v1/"), "")
        self.assertEqual(router._value("vampi_username_path", "", "/users/v1/%2F"), "")
        self.assertEqual(router._value("vampi_username_path", "", "/users/v1/name/extra"), "")

    def test_wordpress_signed_input_rejects_client_routing_overrides(self):
        from datetime import datetime, timezone
        import hashlib
        import hmac

        previous = os.environ.pop("PURPLE_TEAM_SOURCE_REVISION", None)
        try:
            secret = "a" * 64
            event = {"app_id": purple_ids.APP_ID, "environment": purple_ids.ENVIRONMENT,
                     "input_profile": "wordpress_json_title", "correlation_id": "b" * 32,
                     "method": "POST", "target": "/wp-json/wp/v2/posts",
                     "body": '{"title":"Catalog notes: C++ and café review"}',
                     "source_revision": "1" * 40, "timestamp": datetime.now(timezone.utc).isoformat()}
            body = json.dumps(event, ensure_ascii=False).encode()
            signature = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
            self.assertEqual(purple_ids.validate_wordpress_input(body, signature, secret), event)
            event["input_profile"] = "vampi_username_path"
            tampered = json.dumps(event, ensure_ascii=False).encode()
            tampered_signature = hmac.new(secret.encode(), tampered, hashlib.sha256).hexdigest()
            with self.assertRaisesRegex(ValueError, "approved profile"):
                purple_ids.validate_wordpress_input(tampered, tampered_signature, secret)
        finally:
            if previous is not None:
                os.environ["PURPLE_TEAM_SOURCE_REVISION"] = previous

    def test_juice_shop_profile_is_explicit_and_uses_pinned_app_hook(self):
        self.compose({"image": onboard.JUICE_SHOP_APP_IMAGE, "expose": ["3000"],
                      "labels": {"com.purple-team.http.health": "/"}})
        result = self.run_action("inspect", "--ids-profile", "juice-shop")
        self.assertEqual(result["ids"], {"routes": ["/rest/products/search"],
                                          "test_route": None, "profile": "juice-shop"})
        self.assertTrue(result["coverage"]["app_hook"]["required"])
        self.assertTrue(result["coverage"]["app_hook"]["enabled_only_with_ids_overlay"])
        services, volumes, dependencies, ports, source_hash = onboard.read_compose(self.file)
        found = onboard.discover(services, dependencies, ports, None, None, None, None)
        ids = onboard.ids_config([], None, "juice-shop")
        files = onboard.lab_files("compose.json", "prelaunch", found, services, volumes, source_hash, ids)
        base = json.loads(files[onboard.LAB / "compose.json"])
        overlay = json.loads(files[onboard.LAB / "compose.ids.json"])
        self.assertNotIn("PURPLE_TEAM_EVENT_SECRET", base["services"]["web"].get("environment", {}))
        self.assertNotIn("app-events", base["networks"])
        self.assertEqual(set(overlay["networks"]), {"app-events"})
        self.assertIn("app-events", overlay["services"]["detector"]["networks"])
        self.assertIn("app-events", overlay["services"]["web"]["networks"])
        self.assertEqual(overlay["services"]["detector"]["command"], ["serve-juice-shop-profile"])
        self.assertIn("proxy_set_header X-Purple-Request-Target $request_uri;",
                      files[onboard.LAB / "nginx.ids.conf"])
        self.assertIn('map "$request_method:$request_uri" $ids_route {',
                      files[onboard.LAB / "nginx.ids.conf"])
        self.assertIn("set $purple_request_id $request_id;", files[onboard.LAB / "nginx.ids.conf"])
        self.assertIn("proxy_set_header X-Purple-Request-ID $purple_request_id;",
                      files[onboard.LAB / "nginx.ids.conf"])
        self.assertIn("add_header X-Purple-Request-ID $purple_request_id always;",
                      files[onboard.LAB / "nginx.ids.conf"])
        self.assertNotIn("X-Purple-Input-Value", files[onboard.LAB / "nginx.ids.conf"])
        self.assertNotIn("set $ids_input_profile $ids_input_profile;",
                         files[onboard.LAB / "nginx.ids.conf"])
        self.assertIn("verifyLocalXssChallenge", files[onboard.LAB / "juice-shop-socket-probe.cjs"])
        self.assertNotIn("PURPLE_TEAM_EVENT_SECRET", base["services"]["web"].get("environment", {}))
        with self.assertRaisesRegex(onboard.LabError, "pinned app image"):
            self.compose()
            services, volumes, dependencies, ports, source_hash = onboard.read_compose(self.file)
            found = onboard.discover(services, dependencies, ports, None, None, None, None)
            onboard.require(services[found["service"]]["image"] == onboard.JUICE_SHOP_APP_IMAGE,
                            "The Juice Shop profile requires the pinned app image with its signed Socket.IO input hook")

    def test_juice_shop_monitoring_disabled_forwarding_checks_ordinary_inputs(self):
        results = []

        def fake_probe(compose, route):
            results.append(route)
            return subprocess.CompletedProcess([], 0, stdout="200\n", stderr=""), 200

        with patch.object(onboard, "proxy_probe", side_effect=fake_probe):
            report = onboard.verify_juice_shop_forwarding(("docker", "compose"))
        self.assertEqual(report["status"], "PASS")
        self.assertFalse(report["monitoring_enabled"])
        self.assertEqual([row["case"] for row in report["cases"]],
                         ["plain", "apostrophe", "unicode", "empty", "missing"])
        self.assertNotIn("O'Brien", " ".join(results))
        self.assertTrue(all(route.startswith("/rest/products/search") for route in results))

    def test_approved_sqli_fixture_is_hash_pinned_and_never_echoed(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "fixture.json"
            sample = "x" * 26
            fixture.write_text(json.dumps({"value": sample}), encoding="utf-8")
            value_hash = onboard.hashlib.sha256(sample.encode()).hexdigest()
            with patch.object(onboard, "APPROVED_SQLI_FIXTURE_SHA256", value_hash):
                path, metadata = onboard.validate_approved_sqli_fixture(fixture)
            self.assertEqual(path, fixture.resolve())
            self.assertEqual(metadata, {"value_sha256": value_hash, "value_bytes": 26})
            self.assertNotIn(sample, json.dumps(metadata))
            fixture.write_text(json.dumps({"value": "different"}), encoding="utf-8")
            with patch.object(onboard, "APPROVED_SQLI_FIXTURE_SHA256", value_hash):
                with self.assertRaisesRegex(onboard.LabError, "previously approved offline fixture"):
                    onboard.validate_approved_sqli_fixture(fixture)

    def test_approved_fixture_requires_ids_and_a_verified_profile(self):
        self.docker.stop()
        for meta, ids_enabled, alert_test in (
            ({"app_profile": "generic", "ids": {"profile": None}}, True, True),
            ({"app_profile": "juice-shop", "ids": {"profile": "juice-shop"}}, False, True),
            ({"app_profile": "vampi", "ids": {"profile": "wordpress"}}, True, False),
        ):
            with self.subTest(meta=meta, ids_enabled=ids_enabled, alert_test=alert_test):
                with self.assertRaisesRegex(onboard.LabError, "verified SQLi profile"):
                    onboard.check({}, meta, "a" * 40, ids_enabled, alert_test, Path("fixture.json"))

    def test_offline_profile_fixture_uses_only_the_configured_scorer_paths(self):
        method, path, body, headers, metadata = offline_profile_fixture.profile_request(
            "vampi", "café", "app-123", "isolated-lab", "a" * 40, "")
        self.assertEqual((method, path), ("GET", "/score"))
        self.assertEqual(headers["X-Purple-Route"], "/users/v1/")
        self.assertEqual(headers["X-Purple-Input-Profile"], "vampi_username_path")
        self.assertEqual(headers["X-Purple-Request-Target"], "/users/v1/caf%C3%A9")
        self.assertIsNone(body)
        self.assertRegex(metadata["request_id"], r"^[0-9a-f]{32}$")

        method, path, body, headers, metadata = offline_profile_fixture.profile_request(
            "wordpress", "café", "app-123", "isolated-lab", "a" * 40, "s" * 32)
        event = json.loads(body)
        expected = hmac.new(b"s" * 32, body, hashlib.sha256).hexdigest()
        self.assertEqual((method, path), ("POST", "/score-json"))
        self.assertEqual(headers["X-Purple-Signature"], expected)
        self.assertEqual(event["input_profile"], "wordpress_json_title")
        self.assertEqual(json.loads(event["body"]), {"title": "café"})
        self.assertRegex(metadata["correlation_id"], r"^[0-9a-f]{32}$")

    def test_juice_shop_handoff_checks_proxy_fallback_and_signed_decoded_values(self):
        cases = [
            ("apostrophe", 16, 42, 0.14090513546397232),
            ("empty", 0, 24, 0.0484599090938713),
            ("exact_200_utf16_units", 200, 224, 0.17703726817146703),
            ("missing", 0, 21, 0.04796552765001481),
            ("over_200_utf16_units", 200, 225, 0.17703726817146703),
            ("plain", 23, 51, 0.12906958747654743),
            ("technical", 13, 45, 0.17816811370494323),
            ("unicode", 12, 46, 0.12227209366983077),
        ]
        expected_sqli = []
        searches = []
        events = []
        for index, (case, input_bytes, target_bytes, score) in enumerate(cases, start=1):
            request_id = f"{index:032x}"
            selected = "B" if input_bytes else "A"
            version = "sqli-superviz26-char-superviz26-v1-dev" if selected == "B" else "v1-17914f353edfc958"
            threshold = 0.35786529154200997 if selected == "B" else 0.20708153611682614
            expected_sqli.append({"case": case, "input_bytes": input_bytes, "target_utf8_bytes": target_bytes,
                                  "score": score, "threshold": threshold, "flag": False})
            searches.append({"case": case, "http_status": 200, "request_id": request_id})
            events.append({"event": "decision", "request_id": request_id,
                           "input_profile": "juice_shop_query", "router_version": "profile-router-sqli-v2",
                           "selected_model": selected, "model_version": version, "models_scored": 1,
                           "input_bytes": input_bytes, "score": score, "threshold": threshold,
                           "classification": []})
            if input_bytes:
                events.append({"event": "decision", "signal_profile": "sqli_search",
                               "source": "signed_app_input", "router_version": "profile-router-sqli-v2",
                               "selected_model": "B", "model_version": "sqli-superviz26-char-superviz26-v1-dev",
                               "input_bytes": input_bytes, "threshold": 0.35786529154200997,
                               "scores": {"sqli": score}, "classification": []})
        xss_expected = []
        for case, target_bytes in (("apostrophe", 28), ("at_target_limit", 2048), ("empty", 10),
                                   ("missing", 7), ("over_target_limit", 2049), ("plain", 37),
                                   ("technical", 31), ("unicode", 32)):
            no_score = case in ("missing", "over_target_limit")
            score = None if no_score else 0.2
            xss_expected.append({"case": case, "target_utf8_bytes": target_bytes, "score": score,
                                 "threshold": 0.7574261506846934, "flag": False, "no_score": no_score})
            if not no_score:
                events.append({"event": "decision", "signal_profile": "xss_search",
                               "source": "signed_app_input", "target_utf8_bytes": target_bytes,
                               "scores": {"xss": score}, "classification": []})
        report = onboard.verify_juice_shop_handoff(
            {"sqli": expected_sqli, "xss": xss_expected}, {"searches": searches}, events,
            onboard.juice_shop_profile_inputs())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["sqli_signed_value_no_score_cases"], ["empty", "missing"])
        self.assertEqual(report["sqli_proxy_router_decisions"][1]["selected_model"], "A")
        self.assertEqual(report["sqli_proxy_router_decisions"][2]["selected_model"], "B")
        self.assertEqual(report["xss_no_score_cases"], ["missing", "over_target_limit"])

    def test_compose_failure_diagnostic_names_subcommand(self):
        failed = subprocess.CompletedProcess([], 1, stdout="", stderr="private runtime detail")
        with patch.object(onboard.subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(onboard.LabError, "docker exec failed") as raised:
                onboard.call("docker", "compose", "--env-file", "lab.env", "-p", "test",
                             "-f", "compose.json", "-f", "overlay.json", "exec", "detector", "true")
        self.assertNotIn("private runtime detail", str(raised.exception))

    def test_install_rollback_removes_only_unchanged_created_files(self):
        self.compose()
        services, volumes, dependencies, ports, source_hash = onboard.read_compose(self.file)
        found = onboard.discover(services, dependencies, ports, None, None, None, None)
        files = onboard.lab_files("compose.json", "unknown", found, services, volumes, source_hash)
        preexisting = onboard.LAB / "onboarding.json"
        preexisting.parent.mkdir()
        preexisting.write_text(files[preexisting], encoding="utf-8")
        self.assertEqual(onboard.install(files, write=True), len(files))
        rolled_back = onboard.rollback()
        self.assertIn(".purple-team/onboarding.json", rolled_back["retained_preexisting"])
        self.assertTrue(preexisting.exists())
        self.assertFalse((onboard.LAB / "install-record.json").exists())
        self.assertFalse((onboard.LAB / "compose.json").exists())

    def test_rollback_refuses_to_delete_a_changed_managed_file(self):
        self.compose()
        self.run_action("install", "--confirm-lab-inputs")
        generated = onboard.LAB / "compose.json"
        generated.write_text("changed", encoding="utf-8")
        with self.assertRaisesRegex(onboard.LabError, "no files were removed"):
            onboard.rollback()
        self.assertTrue((onboard.LAB / "install-record.json").exists())
        self.assertTrue(generated.exists())

    def test_coverage_manifest_shows_configured_and_unsupported_categories(self):
        self.compose()
        services, volumes, dependencies, ports, source_hash = onboard.read_compose(self.file)
        found = onboard.discover(services, dependencies, ports, None, None, None, None)
        ids = onboard.ids_config(["/health"], None)
        files = onboard.lab_files("compose.json", "unknown", found, services, volumes, source_hash, ids)
        manifest = json.loads(files[onboard.LAB / "onboarding.json"])
        coverage = manifest["coverage"]
        categories = coverage["categories"]

        self.assertEqual(set(categories), set(onboard.CATEGORIES))
        self.assertEqual((categories["sqli"]["status"], categories["xss"]["status"]),
                         ("configured", "configured"))
        self.assertEqual(categories["sqli"]["routes"], ["/health"])
        self.assertIn("query and body omitted", categories["xss"]["signal"])
        self.assertEqual(categories["path_traversal"]["status"], "unsupported")
        self.assertFalse(any(row["status"] == "verified" for row in categories.values()))
        self.assertEqual(manifest["app_id"], f"web-{source_hash[:16]}")
        self.assertEqual(manifest["environment"], "isolated-lab")
        overlay = json.loads(files[onboard.LAB / "compose.ids.json"])
        self.assertEqual(overlay["services"]["detector"]["environment"]["PURPLE_TEAM_APP_ID"],
                         manifest["app_id"])
        self.assertEqual(overlay["services"]["detector"]["environment"]["PURPLE_TEAM_ENVIRONMENT"],
                         manifest["environment"])

        no_ids = json.loads(onboard.lab_files("compose.json", "unknown", found, services, volumes,
                                              source_hash)[onboard.LAB / "onboarding.json"])
        self.assertTrue(all(row["status"] == "unsupported"
                            for row in no_ids["coverage"]["categories"].values()))

    def test_ids_overlay_is_opt_in_and_reinstall_is_unchanged(self):
        self.compose()
        services, volumes, dependencies, ports, source_hash = onboard.read_compose(self.file)
        found = onboard.discover(services, dependencies, ports, None, None, None, None)
        ids = onboard.ids_config(["/", "/api/products"], "/")
        files = onboard.lab_files("compose.json", "prelaunch", found, services, volumes, source_hash, ids)
        base = json.loads(files[onboard.LAB / "compose.json"])
        overlay = json.loads(files[onboard.LAB / "compose.ids.json"])
        alert = json.loads(files[onboard.LAB / "compose.ids-test.json"])
        self.assertNotIn("detector", base["services"])
        self.assertEqual(set(overlay["services"]), {onboard.PROXY, "detector"})
        self.assertEqual(overlay["services"]["detector"]["environment"]["PURPLE_TEAM_IDS_ROUTES"],
                         '["/","/api/products"]')
        self.assertEqual(alert["services"]["detector"]["command"], ["serve-inert"])
        self.assertIn("~^GET:/api/products$ /api/products;", files[onboard.LAB / "nginx.ids.conf"])
        self.assertNotIn("/private", files[onboard.LAB / "nginx.ids.conf"])
        self.assertEqual(onboard.install(files, write=True), len(files) + 1)
        self.assertEqual(onboard.install(files, write=True), 0)

    def test_app_provided_defensive_service_runs_after_proxy_check(self):
        self.docker.stop()
        self.compose()
        model = json.loads(self.file.read_text())
        model["services"]["checks"] = {
            "image": onboard.PYTHON,
            "depends_on": ["web"],
            "command": ["python", "-c", "print('app check passed')"],
        }
        self.file.write_text(json.dumps(model))
        services, volumes, dependencies, ports, source_hash = onboard.read_compose(self.file)
        found = onboard.discover(services, dependencies, ports, "web", None, None, "checks")
        files = onboard.lab_files("compose.json", "prelaunch", found, services, volumes, source_hash)
        resolved = json.loads(files[onboard.LAB / "compose.json"])
        self.assertEqual(resolved["services"][onboard.PROXY]["image"], onboard.NGINX)
        self.assertEqual(resolved["services"][onboard.PROXY]["pull_policy"], "never")
        self.assertEqual(resolved["services"][onboard.PROBE]["image"], onboard.PYTHON)
        self.assertEqual(resolved["services"][onboard.PROBE]["pull_policy"], "never")
        resolved["services"][onboard.PROXY]["volumes"] = [{
            "type": "bind", "source": str((onboard.LAB / "nginx.conf").resolve()),
            "target": "/etc/nginx/conf.d/default.conf", "read_only": True,
        }]
        calls = []
        image_id = "sha256:" + "3" * 64

        def fake_call(*args, **kwargs):
            calls.append(args)
            if args[:3] == ("docker", "context", "inspect"):
                output = '[{"Endpoints":{"docker":{"Host":"unix:///var/run/docker.sock"}}}]'
            elif args[:3] == ("docker", "info", "--format"):
                output = "linux 29.7.2"
            elif args[:2] == ("docker", "compose") and "config" in args:
                output = json.dumps(resolved)
            elif args[:3] == ("docker", "network", "inspect"):
                output = json.dumps([{"Internal": True, "EnableIPv6": False, "Driver": "bridge",
                                      "Options": {onboard.GATEWAY_MODE: "isolated"}}])
            elif args[:3] == ("docker", "image", "inspect"):
                image_ref = args[-1]
                output = (onboard.NGINX_IMAGE_ID if image_ref == onboard.NGINX else
                          onboard.PYTHON_IMAGE_ID if image_ref == onboard.PYTHON else image_id)
                code = 0
            elif args[:2] == ("docker", "compose") and "run" in args:
                output = "200\n" if onboard.PROBE in args else ""
            elif args[:2] == ("docker", "compose") and "ps" in args:
                output = "app-container"
            elif args[:2] == ("docker", "inspect"):
                output = image_id
            else:
                output = ""
            return subprocess.CompletedProcess(args, 0, stdout=output, stderr="")

        onboard.install(files, write=True)
        meta = json.loads((onboard.LAB / "onboarding.json").read_text())
        with patch.object(onboard, "call", side_effect=fake_call), contextlib.redirect_stdout(io.StringIO()) as out:
            result = onboard.check(files, meta, "a" * 40)
        report = json.loads(out.getvalue())
        run_calls = [call for call in calls if call[:2] == ("docker", "compose") and "run" in call]
        self.assertEqual(result, 0)
        self.assertEqual(report["defensive_checks"], "passed")
        self.assertEqual(report["defensive_image"]["image_id"], onboard.PYTHON_IMAGE_ID)
        self.assertTrue(report["cleanup"]["passed"])
        self.assertTrue(report["passed"])
        self.assertLess(next(i for i, call in enumerate(run_calls) if onboard.PROBE in call),
                        next(i for i, call in enumerate(run_calls) if "checks" in call))

    def test_generated_workflow_builds_checked_out_app_and_optional_seed_before_the_lab_check(self):
        self.compose()
        self.run_action("install", "--confirm-lab-inputs", "--catalog-route", "/api/products",
                        "--catalog-contains", "Notebook")
        workflow = (Path(".github/workflows/purple-team-compose.yml")).read_text()
        workflow_yaml = onboard.yaml.safe_load(workflow)
        workflow_steps = workflow_yaml["jobs"]["lab"]["steps"]
        runtime_step = next(step for step in workflow_steps
                            if step.get("name") == "Prepare pinned Purple Team runtime images")
        compose = json.loads((onboard.LAB / "compose.json").read_text())
        self.assertLess(workflow.index("Build the checked-out app image"),
                        workflow.index(".purple-team/onboard.py check"))
        self.assertLess(workflow.index("Build the app-provided seed image"),
                        workflow.index(".purple-team/onboard.py check"))
        self.assertLess(workflow.index("Prepare pinned Purple Team runtime images"),
                        workflow.index(".purple-team/onboard.py check"))
        self.assertIn("docker.io/library/nginx@sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3", workflow)
        self.assertIn("docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177", workflow)
        self.assertIn("purple-team/local/nginx-pinned:0dcc88822d45", workflow)
        self.assertIn("purple-team/local/python-pinned:05a994d2344e", workflow)
        self.assertEqual(workflow.count("docker pull \"docker.io/library/"), 2)
        self.assertEqual(workflow.count("test \"$(docker image inspect --format '{{.Id}}'"), 2)
        self.assertIn("docker pull \"docker.io/library/nginx@sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3\"", runtime_step["run"])
        self.assertIn("docker pull \"docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177\"", runtime_step["run"])
        self.assertIn("= \"sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3\"", runtime_step["run"])
        self.assertIn("= \"sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177\"", runtime_step["run"])
        self.assertLess(workflow_steps.index(runtime_step),
                        next(i for i, step in enumerate(workflow_steps)
                             if ".purple-team/onboard.py check" in step.get("run", "")))
        self.assertIn("if test -f Dockerfile; then", workflow)
        self.assertIn('image="purple-team/onboarded-app:${GITHUB_SHA}"', workflow)
        self.assertIn('docker build --tag "$image" .', workflow)
        self.assertIn('docker build --build-arg "APP_IMAGE=$PURPLE_TEAM_APP_IMAGE"', workflow)
        self.assertIn("PURPLE_TEAM_APP_IMAGE", workflow)
        self.assertIn("PURPLE_TEAM_EXPECTED_IMAGE_ID", workflow)
        self.assertIn("PURPLE_TEAM_DEFENSIVE_IMAGE_ID", workflow)
        self.assertIn("pull_request:", workflow)
        self.assertIn("contents: read", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertEqual(compose["services"]["web"]["image"], "${PURPLE_TEAM_APP_IMAGE:-example:lab}")
        manifest = json.loads((onboard.LAB / "onboarding.json").read_text())
        self.assertEqual(manifest["catalog_route"], "/api/products")
        self.assertEqual(manifest["catalog_contains"], ["Notebook"])
        self.assertIn("timeout-minutes: 45", workflow)

    def test_catalog_content_mismatch_fails_even_when_health_is_200(self):
        self.docker.stop()
        self.compose()
        services, volumes, dependencies, ports, source_hash = onboard.read_compose(self.file)
        found = onboard.discover(services, dependencies, ports, "web", None, None, None,
                                 "/api/products", ["Notebook"])
        files = onboard.lab_files("compose.json", "unknown", found, services, volumes, source_hash)
        onboard.install(files, write=True)
        meta = json.loads((onboard.LAB / "onboarding.json").read_text())
        resolved = json.loads(files[onboard.LAB / "compose.json"])
        resolved["services"][onboard.PROXY]["volumes"] = [{
            "type": "bind", "source": str((onboard.LAB / "nginx.conf").resolve()),
            "target": "/etc/nginx/conf.d/default.conf", "read_only": True,
        }]
        image_id = "sha256:" + "4" * 64

        def fake_call(*args, **kwargs):
            if args[:3] == ("docker", "context", "inspect"):
                output, code = '[{"Endpoints":{"docker":{"Host":"unix:///var/run/docker.sock"}}}]', 0
            elif args[:3] == ("docker", "info", "--format"):
                output, code = "linux 29.7.2", 0
            elif args[:3] == ("docker", "image", "inspect"):
                image_ref = args[-1]
                output = (onboard.NGINX_IMAGE_ID if image_ref == onboard.NGINX else
                          onboard.PYTHON_IMAGE_ID if image_ref == onboard.PYTHON else image_id)
                code = 0
            elif args[:2] == ("docker", "compose") and "config" in args:
                output, code = json.dumps(resolved), 0
            elif args[:3] == ("docker", "network", "inspect"):
                output, code = json.dumps([{"Internal": True, "EnableIPv6": False, "Driver": "bridge",
                                            "Options": {onboard.GATEWAY_MODE: "isolated"}}]), 0
            elif args[:2] == ("docker", "compose") and "run" in args:
                if args[-1].startswith("["):
                    output = json.dumps({"http_status": 200, "expected_contains": ["Notebook"],
                                         "matched_contains": [], "response_sha256": "0" * 64,
                                         "passed": False})
                    code = 1
                else:
                    output, code = "200\n", 0
            elif args[:2] == ("docker", "compose") and "ps" in args:
                output, code = "app-container", 0
            elif args[:2] == ("docker", "inspect"):
                output, code = image_id, 0
            else:
                output, code = "", 0
            return subprocess.CompletedProcess(args, code, stdout=output, stderr="")

        with (
            patch.object(onboard, "call", side_effect=fake_call),
            patch.dict(os.environ, {"PURPLE_TEAM_EXPECTED_IMAGE_ID": image_id}),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            result = onboard.check(files, meta, "b" * 40)
        report = json.loads(out.getvalue())
        self.assertEqual(result, 1)
        self.assertEqual(report["http_status"], 200)
        self.assertEqual(report["catalog_response"]["http_status"], 200)
        self.assertFalse(report["catalog_response"]["passed"])
        self.assertFalse(report["passed"])
        self.assertTrue(report["teardown"])
        self.assertTrue(report["cleanup"]["passed"])
        self.assertIn("catalog response", report["error"].lower())

    def test_wrong_running_image_fails_after_http_200_and_tears_down(self):
        self.docker.stop()
        self.compose()
        services, volumes, dependencies, ports, source_hash = onboard.read_compose(self.file)
        found = onboard.discover(services, dependencies, ports, None, None, None, None)
        files = onboard.lab_files("compose.json", "unknown", found, services, volumes, source_hash)
        onboard.install(files, write=True)
        meta = json.loads((onboard.LAB / "onboarding.json").read_text())
        resolved = json.loads(files[onboard.LAB / "compose.json"])
        resolved["services"][onboard.PROXY]["volumes"] = [{
            "type": "bind", "source": str((onboard.LAB / "nginx.conf").resolve()),
            "target": "/etc/nginx/conf.d/default.conf", "read_only": True,
        }]
        wrong_image_id = "sha256:" + "2" * 64
        calls = []

        def fake_call(*args, **kwargs):
            calls.append(args)
            if args[:3] == ("docker", "context", "inspect"):
                output = '[{"Endpoints":{"docker":{"Host":"unix:///var/run/docker.sock"}}}]'
            elif args[:3] == ("docker", "info", "--format"):
                output = "linux 29.7.2"
            elif args[:3] == ("docker", "image", "inspect"):
                image_ref = args[-1]
                output = (onboard.NGINX_IMAGE_ID if image_ref == onboard.NGINX else
                          onboard.PYTHON_IMAGE_ID if image_ref == onboard.PYTHON else wrong_image_id)
                code = 0
            elif args[:2] == ("docker", "compose") and "config" in args:
                output = json.dumps(resolved)
            elif args[:3] == ("docker", "network", "inspect"):
                output = json.dumps([{"Internal": True, "EnableIPv6": False, "Driver": "bridge",
                                      "Options": {onboard.GATEWAY_MODE: "isolated"}}])
            elif args[:2] == ("docker", "compose") and "run" in args:
                output = "200\n"
            elif args[:2] == ("docker", "compose") and "ps" in args:
                output = "app-container"
            elif args[:2] == ("docker", "inspect"):
                output = wrong_image_id
            else:
                output = ""
            return subprocess.CompletedProcess(args, 0, stdout=output, stderr="")

        expected_image_id = "sha256:" + "1" * 64
        with (
            patch.object(onboard, "call", side_effect=fake_call),
            patch.dict(os.environ, {"PURPLE_TEAM_EXPECTED_IMAGE_ID": expected_image_id}),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            result = onboard.check(files, meta, "a" * 40)

        report = json.loads(out.getvalue())
        self.assertEqual(result, 1)
        self.assertEqual(report["http_status"], 200)
        self.assertTrue(report["proxy_access"])
        self.assertEqual(report["expected_image_id"], expected_image_id)
        self.assertEqual(report["running_image_id"], wrong_image_id)
        self.assertFalse(report["image_id_verified"])
        self.assertFalse(report["passed"])
        self.assertTrue(report["teardown"])
        self.assertTrue(any(args[:2] == ("docker", "compose") and "down" in args for args in calls))


if __name__ == "__main__":
    unittest.main()
