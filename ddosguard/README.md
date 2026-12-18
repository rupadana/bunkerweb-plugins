# DDoS Guard plugin

Protects BunkerWeb services against HTTP (layer 7) floods:

- **Per-IP flood**: an IP sending more than `DDOSGUARD_IP_THRESHOLD` requests per window is banned from the service for `DDOSGUARD_BAN_TIME` seconds.
- **Distributed flood**: when the whole service receives more than `DDOSGUARD_SERVICE_THRESHOLD` requests per window, attack mode starts. Every IP is then limited to `DDOSGUARD_ATTACK_IP_THRESHOLD` requests per window and gets HTTP 429 above that.

It works without a BunkerWeb PRO license. Its id and settings (`ddosguard`, `DDOSGUARD_*`) differ from the PRO "Anti DDoS" plugin (`antiddos`), so both can be installed side by side.

Whitelisted clients are never counted. With `SECURITY_MODE=detect`, floods are only logged.

Tested with BunkerWeb 1.6.20.

## Setup

Copy the `ddosguard` folder into the scheduler's plugin folder (`/data/plugins` in the Docker image), readable by UID/GID 101, then set:

```yaml
USE_DDOSGUARD: "yes"
PLUGINS_ORDER_ACCESS: "ssl mtls whitelist ddosguard"
```

`PLUGINS_ORDER_ACCESS` matters. Without it the built-in rate limit (`USE_LIMIT_REQ`, on by default) runs first, and the requests it rejects are never counted here.

If BunkerWeb is behind a CDN or load balancer, configure [real IP](https://docs.bunkerweb.io/latest/features/#real-ip) first. Otherwise all visitors share the proxy's IP, and the plugin bans the proxy.

## Report

The plugin page in the BunkerWeb web UI (**Plugins > DDoS Guard**) shows:

| Counter                | Meaning                                          |
| ---------------------- | ------------------------------------------------ |
| Requests checked       | Requests counted by the plugin                   |
| IPs banned             | IPs that crossed the per-IP threshold            |
| Flood requests denied  | Requests above the per-IP threshold              |
| Attacks detected       | Times attack mode started                        |
| Limited in attack mode | Requests answered with HTTP 429 in attack mode   |

Below them, a ranking of flooding IPs and a table of events: each IP that crossed the threshold and each start of attack mode, with the request count that triggered it. Banned IPs also appear on the **Bans** page with the reason `ddosguard`.

## Settings

All settings can be set per service.

| Setting                        | Default | Description                                                                       |
| ------------------------------ | ------- | --------------------------------------------------------------------------------- |
| `USE_DDOSGUARD`                 | `no`    | Activate the plugin.                                                              |
| `DDOSGUARD_WINDOW`              | `10`    | Counting window in seconds.                                                       |
| `DDOSGUARD_IP_THRESHOLD`        | `300`   | Requests per window before an IP is banned.                                       |
| `DDOSGUARD_BAN_TIME`            | `3600`  | Ban duration in seconds.                                                          |
| `DDOSGUARD_SERVICE_THRESHOLD`   | `5000`  | Requests per window, all IPs combined, that start attack mode (`0` disables it).  |
| `DDOSGUARD_ATTACK_IP_THRESHOLD` | `50`    | Requests per window allowed for each IP in attack mode.                           |
| `DDOSGUARD_ATTACK_DURATION`     | `60`    | Seconds attack mode stays on after the service was last above its threshold.      |

The defaults are starting points. Set them from your own traffic, well above a normal peak.

The 429 responses count as bad behavior (`BAD_BEHAVIOR_STATUS_CODES`), so an IP that keeps going in attack mode also ends up banned by that core plugin.

## Limits

- It cannot stop floods that fill the network link or the TCP stack (SYN, UDP, amplification). Those need filtering upstream, at your provider or CDN.
- Requests are counted per BunkerWeb instance. Bans are shared between instances when `USE_REDIS=yes`.

## Tests

`./.tests/ddosguard.sh` starts BunkerWeb with Docker and checks bans, whitelist and attack mode.
