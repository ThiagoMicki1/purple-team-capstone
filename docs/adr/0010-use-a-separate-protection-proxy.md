# Use a separate protection proxy

The gate and IDS will run as a separate reverse proxy in the application's request path, rather than as middleware embedded in each app. Production traffic must pass through the proxy, and direct access to the application origin must be restricted so requests cannot bypass inspection or blocking. This keeps traffic inspection and blocking common across future app stacks, while the first capstone profile remains Node.js/Express.
