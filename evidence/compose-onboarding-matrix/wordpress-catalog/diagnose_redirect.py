"""Capture the WordPress health redirect and seed state in the isolated lab."""

import json
import os
import subprocess
from pathlib import Path


APP = Path(r"C:\Users\Thiago Micki\School\Purple Team Test Apps\wordpress-catalog")
EVIDENCE = Path(__file__).parent
ENV = dict(os.environ, PURPLE_TEAM_APP_IMAGE="purple-team/local/wordpress-catalog:lab")
COMPOSE = ["docker", "compose", "--env-file", ".purple-team/lab.env", "-p", "pt-wp-diagnose",
           "-f", ".purple-team/compose.json"]
PROBE = r'''import json,urllib.error,urllib.request
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*args,**kwargs): return None
opener=urllib.request.build_opener(NoRedirect)
for path in ("/wp-json/catalog/v1/health","/wp-json/catalog/v1/health/"):
 try:
  response=opener.open("http://purple-proxy"+path,timeout=10)
  result={"path":path,"status":response.status,"location":response.headers.get("Location"),"body":response.read().decode("utf-8","replace")}
 except urllib.error.HTTPError as error:
  result={"path":path,"status":error.code,"location":error.headers.get("Location"),"body":error.read().decode("utf-8","replace")}
 print(json.dumps(result))
'''


def capture(name, args):
    result = subprocess.run(args, cwd=APP, env=ENV, capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=300)
    with (EVIDENCE / "diagnose-redirect.txt").open("a", encoding="utf-8") as output:
        output.write(f"\n$ {' '.join(args)}\n{result.stdout}\n[stderr]\n{result.stderr}\n[exit_code={result.returncode}]\n")
    return result.returncode


def main():
    (EVIDENCE / "diagnose-redirect.txt").write_text("WordPress preseed startup diagnosis\n", encoding="utf-8")
    try:
        for name, args in (
            ("create", COMPOSE + ["create", "--no-build", "purple-proxy"]),
            ("start", COMPOSE + ["start", "purple-proxy"]),
            ("probe", COMPOSE + ["run", "--rm", "--no-deps", "-T", "--entrypoint", "python",
                                 "purple-probe", "-c", PROBE]),
            ("home", COMPOSE + ["run", "--rm", "--no-deps", "-T", "--entrypoint", "wp", "seed",
                                "--path=/var/www/html", "option", "get", "home"]),
            ("seed", COMPOSE + ["logs", "--no-log-prefix", "--no-color", "seed"]),
            ("web", COMPOSE + ["logs", "--no-log-prefix", "--no-color", "web"]),
        ):
            capture(name, args)
    finally:
        capture("teardown", COMPOSE + ["down", "--volumes", "--remove-orphans"])


if __name__ == "__main__":
    main()
