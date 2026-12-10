# Phone Reverse Tunnel

A small Python reverse tunnel for exposing an HTTP service running on an Android
phone through a public Linux relay. The phone makes the outbound connection, so
the phone does not need an inbound port opened by its carrier.

## Requirements

- Python 3.10+ on both phone and relay
- A Linux relay with a public IP and DNS name
- A TLS certificate/key for the public HTTPS name (for example, from Let's Encrypt)
- A long random shared token

This archive does **not** provide hosting, a domain, or a TLS certificate.

## 1. Relay host

Extract the archive, then create a token:

```sh
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
```

Start the relay (replace values):

```sh
python3 relay/tunnel_relay.py \
  --token 'PASTE_LONG_RANDOM_TOKEN' \
  --cert /etc/letsencrypt/live/YOUR_HOST/fullchain.pem \
  --key /etc/letsencrypt/live/YOUR_HOST/privkey.pem \
  --public-host 0.0.0.0 --public-port 443 \
  --control-host 0.0.0.0 --control-port 8443
```

Allow inbound TCP 443 and 8443 on the relay firewall. The public HTTPS endpoint
is `https://YOUR_HOST/`. The control port is TLS protected.

## 2. Android / Termux

Run your local HTTP server on loopback, for example:

```sh
python -m http.server 8091 --bind 127.0.0.1 --directory "$HOME/share"
```

In another Termux session, run:

```sh
python client/tunnel_client.py \
  --relay YOUR_HOST --control-port 8443 \
  --token 'PASTE_THE_SAME_TOKEN' \
  --local-host 127.0.0.1 --local-port 8091
```

Then open `https://YOUR_HOST/` from another device.

## Notes

- Supports GET and HEAD, with one active public request at a time.
- Requests and responses are streamed in bounded frames.
- The relay and phone authenticate with a shared token; control traffic uses TLS.
- The public endpoint is HTTPS. Keep the token private.
- This is a small utility, not a hardened multi-tenant service. Put it behind
  additional access control before exposing sensitive files.
