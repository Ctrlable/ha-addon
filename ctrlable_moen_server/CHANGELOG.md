# Changelog

## 1.1.0

- Only the site's own network may connect. A router that forwards port 443
  from the internet to this box no longer exposes the server: connections
  from outside the private networks are hung up on before the TLS handshake,
  and logged once an hour per address. Option `allowed_networks` narrows it
  further (for example `10.1.8.0/24`).

## 1.0.0

- Initial release: a Pusher server on the site, so U by Moen showers are
  controlled from Ctrlable Pro without Moen's shared daily message quota.
