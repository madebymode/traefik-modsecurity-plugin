# Traefik Modsecurity Plugin

![Banner](./img/banner.png)

this is a fork of the original: https://github.com/acouvreur/traefik-modsecurity-plugin

This fork introduces alpine images, CRS 4.x suppport, a custom http.transport, and a 429 jail for repeat offenders

see:  https://github.com/traefik/plugindemo#troubleshooting

----

Traefik plugin to proxy requests to [owasp/modsecurity-crs](https://hub.docker.com/r/owasp/modsecurity-crs):apache

![Github Actions](https://img.shields.io/github/actions/workflow/status/madebymode/traefik-modsecurity-plugin/build.yml?style=flat-square&branch=main)
![Go Report](https://goreportcard.com/badge/github.com/madebymode/traefik-modsecurity-plugin?style=flat-square)
![Go Version](https://img.shields.io/github/go-mod/go-version/madebymode/traefik-modsecurity-plugin?style=flat-square)
![Latest Release](https://img.shields.io/github/release/madebymode/traefik-modsecurity-plugin/all.svg?style=flat-square)

- [Traefik Modsecurity Plugin](#traefik-modsecurity-plugin)
    - [Demo](#demo)
    - [Usage (docker-compose.yml)](#usage-docker-composeyml)
    - [How it works](#how-it-works)
    - [Local development (docker-compose.local.yml)](#local-development-docker-composelocalyml)

## Demo

Demo with WAF intercepting relative access in query param.

![Demo](./img/waf.gif)

## Usage (docker-compose.yml)

The [Compose demo](docker-compose.yml) runs the published plugin version. Use
the [local Compose demo](docker-compose.local.yml) to try the source in this
checkout. Both publish the HTTP entry point and dashboard on IPv4 loopback.

1. Run `docker compose up`.
2. Go to http://localhost/website, the request is received without warnings
3. Go to http://localhost/website?test=../etc, the request is intercepted and returned with 403 Forbidden by
   owasp/modsecurity
4. You can you bypass the WAF and check attacks at http://localhost/bypass?test=../etc

## How it works

The plugin sends a copy of the HTTP request to ModSecurity, which proxies
approved requests to the dummy service. WAF responses of 400 or higher are
returned to the client. WAF connection failures return 502.

ModSecurity must return a 2xx before a WebSocket handshake can reach the
backend. The backend handles WebSocket frames after the upgrade. Set
`strictWAF: true` to require a 2xx for regular HTTP requests too. When a 2xx
is required, a redirect or another response below 400 outside the 2xx range
returns 502.

The WAF copy omits connection-specific headers. Subsequent middleware also
receives the request without fields named by `Connection`, except for the
`Connection` and `Upgrade` headers used for protocol switches.

## Configuration

This plugin supports these configuration:

* `modSecurityUrl`: (**mandatory**) absolute HTTP or HTTPS URL for the
  ModSecurity container, with an optional path prefix.
* `timeoutMillis`: (optional) timeout in milliseconds for the http client to talk with modsecurity container. (default 2
  seconds)
* `maxBodySize`: (optional) maximum request body size in bytes. Omit it or use
  zero to let your existing Traefik or WAF limits apply. Requests over a
  configured limit receive HTTP 413.
* `strictWAF`: (optional) enable stricter request forwarding. Defaults to
  false. The local demo enables it and sets `maxBodySize` to 10 MiB.
* `jailEnabled`:  (optional) 429 jail for repeat offenders (based on threshold settings)
* `jailTimeDurationSecs`:  (optional) how long a client will be jailed for, in seconds
* `badRequestsThresholdCount`: (optional) # of 403s a clientIP can trigger from OWASP before being adding to jail
* `badRequestsThresholdPeriodSecs` (optional) # the period, in seconds, that the threshold must meet before a client is added to the 429 jail

Each middleware instance tracks its own jail. Traefik can create separate
instances of the same middleware for different routers.

Each request sent to ModSecurity gets a fresh decision.

## Local development (docker-compose.local.yml)

See [docker-compose.local.yml](docker-compose.local.yml)

`docker compose -f docker-compose.local.yml up` loads the local plugin.

## Releases

Publish Traefik plugin releases manually using a `v1.x.y` tag. Update the
published version in `docker-compose.yml` after the release is available.
