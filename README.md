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
approved requests to the dummy service. A 2xx response allows the original
request to reach the real service. WAF responses of 400 or higher are returned
to the client. Redirects, unexpected statuses, and WAF connection failures
return 502. ModSecurity inspects WebSocket handshakes. The backend handles the
frames after the connection upgrades.

## Configuration

This plugin supports these configuration:

* `modSecurityUrl`: (**mandatory**) absolute HTTP or HTTPS URL for the
  ModSecurity container, with an optional path prefix.
* `timeoutMillis`: (optional) timeout in milliseconds for the http client to talk with modsecurity container. (default 2
  seconds)
* `maxBodySize`: (optional) maximum request body size in bytes. The default is
  10 MiB, and larger bodies receive HTTP 413.
* `jailEnabled`:  (optional) 429 jail for repeat offenders (based on threshold settings)
* `jailTimeDurationSecs`:  (optional) how long a client will be jailed for, in seconds
* `badRequestsThresholdCount`: (optional) # of 403s a clientIP can trigger from OWASP before being adding to jail
* `badRequestsThresholdPeriodSecs` (optional) # the period, in seconds, that the threshold must meet before a client is added to the 429 jail

Each middleware instance tracks its own jail. Traefik can create separate
instances of the same middleware for different routers.

## Local development (docker-compose.local.yml)

See [docker-compose.local.yml](docker-compose.local.yml)

`docker compose -f docker-compose.local.yml up` loads the local plugin.

## Releases

Publish Traefik plugin releases manually using a `v1.x.y` tag. Update the
published version in `docker-compose.yml` after the release is available.
