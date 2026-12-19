# Attempt 7 diagnostic

The isolated request probe ran successfully and returned HTTP 200, a correlation ID, and scorer status 204. Compose also wrote routine container lifecycle lines to stderr; the runner tried to parse those lines together with the final JSON as one JSON document. I changed the evidence parser to read the probe's final JSON line. The isolated project was removed in `finally` and its filtered inventory is empty.
