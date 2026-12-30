# Attack Map plugin

Live world map of the requests BunkerWeb blocked, on a page of the web UI (**Plugins > Attack Map**). It uses the same data as the **Reports** page, so it covers every plugin that blocks: ModSecurity, bad behavior, limits, blacklists, DDoS Guard, AI Trap and the rest.

- An arc flies from the country of origin to your server for each new block, coloured by the plugin that blocked it.
- Circles grow with the number of blocks per country.
- Lists show the top countries, IPs and targeted services, blocks over time, and the latest blocks with their URL.
- **Period** sets what the circles, lists and chart count: the last 15 minutes, hour, 6 hours, 24 hours (default), 7 days or 30 days. Each browser remembers its choice.
- The page loads the statistics first, then the latest blocks, and refreshes both every 5 seconds. **Full screen** suits a wall display.

Tested with BunkerWeb 1.6.20, with and without Redis.

## Setup

Install the plugin, then set:

```yaml
USE_ATTACKMAP: "yes"
ATTACKMAP_TARGET: "-8.65,115.22"
```

| Setting            | Default      | Description                                                              |
| ------------------ | ------------ | ------------------------------------------------------------------------ |
| `USE_ATTACKMAP`    | `no`         | Activate the page.                                                       |
| `ATTACKMAP_TARGET` | `-8.65,115.22` | Location of your servers as latitude,longitude. The default is Bali.  |

`USE_METRICS` must stay on (it is by default). Behind a CDN or load balancer, configure real IP first, otherwise every attack seems to come from the proxy.

## Map outside the web UI

The same map can be served on one of your services, for people who have no account on the web UI. It has its own login and gives no access to any setting. For a domain that only shows the map:

```yaml
SERVER_NAME: "www.example.com map.example.com"
map.example.com_ATTACKMAP_PUBLIC: "yes"
map.example.com_ATTACKMAP_PATH: "/"
map.example.com_ATTACKMAP_USER: "noc"
map.example.com_ATTACKMAP_PASSWORD: "a long random password"
```

| Setting              | Default       | Description                                                      |
| -------------------- | ------------- | ---------------------------------------------------------------- |
| `ATTACKMAP_PUBLIC`   | `no`          | Serve the map on this service.                                   |
| `ATTACKMAP_PATH`     | `/attack-map` | Path of the page.                                                |
| `ATTACKMAP_USER`     | empty         | User name. Nobody can sign in while it is empty.                 |
| `ATTACKMAP_PASSWORD` | empty         | Password, 12 characters or more. Same rule when empty.           |

- **It shows everything**: full IPs, attacked URLs and the domains of all your services. Give the login only to people who may see that.
- Set these on one service, not globally, or every domain serves the map.
- Use HTTPS: the browser sends the password with every request.
- Whitelisted clients must sign in too. Repeated wrong passwords get the IP banned by the bad behavior plugin, unless that IP is whitelisted.
- There is one login per service. Change the password to revoke access.
- Without Redis, the page starts empty after each BunkerWeb restart, and with several instances it only shows the blocks of the one that answers. With `USE_REDIS=yes` it shows the same history as the web UI.

## Limits

- Positions are per country, not per city: that is the precision of the GeoIP database BunkerWeb ships with. VPNs and proxies show the country of their exit.
- Private and unknown IPs are listed but not drawn.
- With Redis, BunkerWeb keeps a summary of the blocks, so a period of 30 days stays complete even after the reports themselves are dropped. The first run counts every report Redis still holds, up to 30 days back. It is updated every 5 seconds. Periods start on whole minutes, hours or days (UTC), so "24 hours" can be up to 30 minutes shorter.
- Without Redis, a period can only count the blocks still in memory: 1,000 per worker by default (`METRICS_MAX_BLOCKED_REQUESTS`). They are lost when BunkerWeb restarts.
- The summary lists the 250 most frequent IPs, countries and services of each bar of the chart. Totals are exact.
- At most 40 arcs are drawn per refresh.
- Requests that `SECURITY_MODE=detect` only logged are left out, since they were not blocked.
- In the web UI, the latest blocks and the live refresh need an administrator account. Other users see the statistics at page load.

## Tests

`./.tests/attackmap.sh` starts BunkerWeb and its web UI with Docker, sends attacks from several countries and checks the page.
