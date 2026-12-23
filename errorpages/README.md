# Error Pages plugin

Replaces BunkerWeb's default error pages with your own HTML, typed or uploaded in the web UI. No files to copy onto the server.

It works without a BunkerWeb PRO license. Its id and settings (`errorpages`, `ERRORPAGES_*`) differ from the PRO "Custom Pages" plugin (`custom_pages`).

Tested with BunkerWeb 1.6.20.

## Setup

Copy the `errorpages` folder into the scheduler's plugin folder (`/data/plugins` in the Docker image), readable by UID/GID 101. Then, in the web UI (**Global Settings** or a service, plugin **Error Pages**):

1. Turn on **Use custom error pages** (`USE_ERRORPAGES`).
2. Paste or upload the HTML of each page you want to replace. Use **Switch to text editor** to paste.

A code left empty keeps the default BunkerWeb page.

| Setting           | Page                      |
| ----------------- | ------------------------- |
| `ERRORPAGES_401_HTML`  | 401 Unauthorized          |
| `ERRORPAGES_403_HTML`  | 403 Forbidden             |
| `ERRORPAGES_404_HTML`  | 404 Not Found             |
| `ERRORPAGES_405_HTML`  | 405 Method Not Allowed    |
| `ERRORPAGES_413_HTML`  | 413 Request Entity Too Large |
| `ERRORPAGES_429_HTML`  | 429 Too Many Requests     |
| `ERRORPAGES_500_HTML`  | 500 Internal Server Error |
| `ERRORPAGES_501_HTML`  | 501 Not Implemented       |
| `ERRORPAGES_502_HTML`  | 502 Bad Gateway           |
| `ERRORPAGES_503_HTML`  | 503 Service Unavailable   |
| `ERRORPAGES_504_HTML`  | 504 Gateway Timeout       |

A page is plain HTML or the same HTML base64-encoded, up to 100,000 characters. Code 400 is not covered: nginx can send it before the request is parsed.

Errors returned by the application behind BunkerWeb are replaced too, including JSON answers such as a 401 from an API. The host of a request must be one of your services: the default server, which answers unknown hosts and bare IPs, keeps the default pages.

## Security

- **The HTML never goes into the nginx configuration.** Lua reads it and sends it at request time. Characters with a meaning in nginx (`$`, quotes, braces, `;`) are sent as typed and cannot change or break the config.
- **Scripts do not run.** The pages are sent with a `Content-Security-Policy` that allows inline CSS and `data:`/`https:` images and fonts, but no JavaScript, forms or frames. A pasted page cannot become a script running on your site.
- **The page is static.** Nothing from the request (URL, headers) is inserted into it, so it cannot reflect attacker input.
- Whoever can edit settings in the web UI can change these pages. Protect the UI accordingly, for example with two-factor authentication.

## Tests

`./.tests/errorpages.sh` starts BunkerWeb with Docker and checks a custom 403 full of nginx syntax, a base64 502, and that other codes keep the default page.
