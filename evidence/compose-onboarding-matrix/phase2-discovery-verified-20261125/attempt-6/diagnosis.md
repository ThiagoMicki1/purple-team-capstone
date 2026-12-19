# Attempt 6 diagnostic

The full IDS check passed and the isolated Compose stack started with the pinned images. The runner's inline Python `-c` probe was altered by Windows PowerShell native argument quoting, stripping Python string delimiters. The request probe therefore failed before sending traffic. The cleanup path removed all resources for project `phase2-express-1d2406f3`. I replaced inline code with a small temporary Python probe file mounted through the installer's existing edge-only probe service; it emits only status and byte-count metadata.
