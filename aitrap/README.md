# AI Trap plugin

Wastes the time of AI agents and scrapers that go looking for secrets, then bans the ones that try to use what they found.

1. A client requests a bait path such as `/.env`. No real page lives there, so legitimate visitors never see it.
2. It gets a "locked secret key vault" with arithmetic puzzles to solve, one level after another (`AITRAP_LEVELS`).
3. After the last level it receives a fake `sk_live_...` API key. The key grants nothing.
4. Any IP that later sends that key in an `Authorization` header or the query string is denied and banned for `AITRAP_BAN_TIME` seconds.

With `SECURITY_MODE=detect`, the game still runs but nobody is banned. Every bait visit, wrong answer and token handout is logged as a warning.

Tested with BunkerWeb 1.6.20.

## Setup

Copy the `aitrap` folder into the scheduler's plugin folder (`/data/plugins` in the Docker image), readable by UID/GID 101, then set:

```yaml
USE_AITRAP: "yes"
```

To lure crawlers that read `robots.txt` and visit what it forbids, list the bait paths there with the robots.txt plugin, for example `ROBOTSTXT_RULE: "Disallow: /api/internal/secret-key"`.

Make sure no real page of the service uses a bait path.

## Settings

All settings can be set per service.

| Setting           | Default                                           | Description                                              |
| ----------------- | ------------------------------------------------- | -------------------------------------------------------- |
| `USE_AITRAP`      | `no`                                              | Activate the plugin.                                     |
| `AITRAP_PATHS`    | `/.env /api/internal/secret-key /admin/api-token` | Space separated bait paths.                              |
| `AITRAP_LEVELS`   | `10`                                              | Puzzles to solve before the fake key is revealed.        |
| `AITRAP_BAN_TIME` | `86400`                                           | Ban duration in seconds for an IP that uses a fake key.  |

## Limits

- Fake keys are remembered for 30 days, per BunkerWeb instance.
- The puzzles are a time sink, not a secret: their numbers are derived from the IP, service and level.
- Only clients that use the key against this service are banned. A key used elsewhere is not detected.

## Tests

`./.tests/aitrap.sh` starts BunkerWeb with Docker, solves the game and checks the ban.

`DEMO=1 ./.tests/aitrap.sh` leaves BunkerWeb running on `http://localhost:18080` (3 levels) so you can play the game yourself.
