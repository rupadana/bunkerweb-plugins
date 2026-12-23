# Attack Map plugin

Live world map of the requests BunkerWeb blocked, on a page of the web UI (**Plugins > Attack Map**). It uses the same data as the **Reports** page, so it covers every plugin that blocks: ModSecurity, bad behavior, limits, blacklists, DDoS Guard, AI Trap and the rest.

- An arc flies from the country of origin to your server for each new block, coloured by the plugin that blocked it.
- Circles grow with the number of blocks per country.
- Lists show the top countries, IPs and targeted services, blocks per minute over the last hour, and the latest blocks with their URL.
- The page refreshes every 5 seconds. **Full screen** suits a wall display.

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

## Limits

- Positions are per country, not per city: that is the precision of the GeoIP database BunkerWeb ships with. VPNs and proxies show the country of their exit.
- Private and unknown IPs are listed but not drawn.
- The page works on the latest 500 blocks, and draws at most 40 arcs per refresh.
- Requests that `SECURITY_MODE=detect` only logged are left out, since they were not blocked.
- Live refresh needs an administrator account. Other users see the state at page load.

## Tests

`./.tests/attackmap.sh` starts BunkerWeb and its web UI with Docker, sends attacks from several countries and checks the page.
