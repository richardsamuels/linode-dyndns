# DynDNS for Linode

Serve `/nic/update` with one Basic login for all zones writable by the
Linode token. Limit its permissions. Supply secrets through the environment.

```sh
export DYNDNS_FOR_LINODE_API_TOKEN="$DNS_TOKEN"
export DYNDNS_FOR_LINODE_USERNAME=router
export DYNDNS_FOR_LINODE_PASSWORD="$ROUTER_PASSWORD"
export DYNDNS_FOR_LINODE_BIND_ADDRESS=127.0.0.1
export DYNDNS_FOR_LINODE_PORT=8080
go run .
```

The first three variables are required. The HTTP listener defaults to all
interfaces on port 8080. Port 0 selects a free port and logs it. Terminate TLS
at a trusted proxy, restrict direct access and disable caching and retries.
Every authenticated method, **including HEAD**, can write DNS. Use TCP probes.

```sh
curl -u router 'https://dns.example.org/nic/update?hostname=home.example.org&myip=192.0.2.1'
```

Behind a proxy always send `myip`. Missing or empty values use the direct
peer and ignore forwarded headers. IPv4 and mapped IPv4 select A, IPv6 selects
AAAA. The first value of each query parameter wins.

- Send up to 20 comma-separated names. Malformed query encoding, invalid IPs,
  leading or interior empty labels and invalid batches return 400 `notfqdn`
  before any provider call. Names match without regard to ASCII case. Zone apex names work.
  A final dot yields `nohost`.
- Results follow input order including duplicates, one per line. The first
  error sets HTTP status (404 `nohost`, 500 `dnserr`). Later updates can still
  succeed. Provider 401/403 returns `dnserr` and leaves the service running.
- A matching address anywhere in the record set yields `nochg`. Otherwise
  create or update a single record (`good`). Multiple candidates yield
  `dnserr` without replacement.
- Allow 30 seconds per batch, 10 per provider call. Redirects and SDK retries
  are disabled, including read retries. A failed write may have committed.
  Each batch attempts one write at most per zone, name and type. A stale
  duplicate read can yield `dnserr`. Check DNS before resubmitting. Separate
  requests re-list records and can race.

Run `go test ./...` and `go test -race ./...` with the service token unset.
Tests use loopback servers and synthetic credentials.
