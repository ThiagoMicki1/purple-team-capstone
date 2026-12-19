import os, sys
sys.path[:0] = ["/protection", "/"]
from ids import ScoringHandler, ScoringServer
server = ScoringServer(("0.0.0.0", 9000), ScoringHandler)
server.app_event_secret = os.environ["PURPLE_TEAM_APP_EVENT_SECRET"]
server.input_profiles = []
server.detector = None
server.sqli_router = None
server.xss_candidate = None
server.inert = True
server.routes = set()
server.serve_forever()