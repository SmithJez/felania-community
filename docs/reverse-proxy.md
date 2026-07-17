# HTTPS reverse proxy

Set these values in `.env`:

```dotenv
PUBLIC_URL=https://edge.example.com
COOKIE_SECURE=true
```

The default Compose mapping publishes port 8080 only on `127.0.0.1`. Keep `FELANIA_BIND_ADDRESS=127.0.0.1` when the proxy runs on the same host. If a proxy on another trusted host must connect, set an explicit private bind address and restrict it with a host firewall.

Example Caddy configuration:

```caddyfile
edge.example.com {
  reverse_proxy 127.0.0.1:8080
}
```

Example nginx location:

```nginx
server {
  listen 443 ssl;
  server_name edge.example.com;

  location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  }
}
```

Use a certificate trusted by every managed device. Do not disable TLS verification in the Agent.
