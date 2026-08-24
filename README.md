# KUBIK Domain Filter

A deliberately small, read-only NestJS API that publishes centrally maintained domain blocklists and generates MikroTik RouterOS v7 rules.

The first location is `obabisplatanos`. Its generated configuration restricts only the Guest network (`192.168.88.0/24`); the Private LAN (`192.168.2.0/24`) is not referenced or modified.

## Architecture

```text
domainfilter.kubik.gr
        |
        | HTTPS fetch every hour
        v
    MikroTik hEX
        |
        | local RouterOS filtering
        v
Guest 192.168.88.0/24
```

There is no database, authentication, dashboard, external DNS provider or runtime dependency on the API. TypeScript files are the source of truth. If the API is unavailable, the router keeps its existing local rules and normal Internet access continues.

## Installation and development

Requirements: Node.js 22 or newer and npm.

```bash
npm install
npm run start:dev
```

The API listens on `http://localhost:3000` by default. `PORT` is the only optional environment variable.

## Production build

```bash
npm ci
npm run build
npm start
```

## Endpoints

| Endpoint | Description |
| --- | --- |
| `GET /api/v1/obabisplatanos/domains` | Sorted, deduplicated JSON domain list |
| `GET /api/v1/obabisplatanos/domains.txt` | One domain per line (`text/plain`) |
| `GET /api/v1/obabisplatanos/mikrotik` | Generated RouterOS v7 script (`text/plain`) |

An unknown location returns `404 Not Found`.

## Maintaining domains

Edit [`src/blocklist/lists/obabisplatanos.ts`](src/blocklist/lists/obabisplatanos.ts). Keep domains grouped by service and add only reviewed service-owned domains. The API normalizes case, removes duplicates and sorts the combined output.

Do not add shared CDN domains or guessed hostnames: blocking them may affect unrelated websites. The `youtube` group is currently empty. The `piracy` group uses the published [EDPPI block list](https://edppi.gr/decisions).

To add a location:

1. Create a list file under `src/blocklist/lists/`.
2. Import it and add one explicit entry to `LOCATIONS` in [`src/blocklist/lists/index.ts`](src/blocklist/lists/index.ts).
3. Set that location's Guest subnet and WAN interface.

No filenames are derived from URL input.

## RouterOS v7 filtering

The generated script:

- redirects only Guest UDP/TCP DNS traffic on port 53 to the MikroTik resolver;
- permits resolver access from the Guest subnet and blocks DNS access arriving from `ether1`;
- blocks Guest DNS-over-TLS on TCP 853 and DNS-over-QUIC on UDP 853;
- rejects matching TCP 443 connections using RouterOS `tls-host` (TLS SNI);
- includes a disabled, Guest-only UDP 443 rule that can optionally force HTTP/3 clients to fall back to TCP;
- creates no forwarding or NAT rule for the Private LAN.

Every owned entry has a comment beginning with `KUBIK-DOMAIN-FILTER:obabisplatanos`. A refresh removes and recreates only entries with that exact managed prefix, so repeated imports are idempotent and unrelated administrator rules are preserved. Generated rules are moved ahead of rules such as FastTrack so matching traffic is inspected.

Review the generated configuration before first use:

```routeros
/tool fetch url="https://domainfilter.kubik.gr/api/v1/obabisplatanos/mikrotik" \
    dst-path="kubik-domain-filter-obabisplatanos.rsc" \
    check-certificate=yes
/import file-name="kubik-domain-filter-obabisplatanos.rsc" verbose=yes dry-run
```

Back up the router configuration before the first import. Confirm that the Guest subnet is `192.168.88.0/24`, WAN is `ether1`, the router firewall already allows established/related traffic, and the router can resolve upstream DNS.

## Fail-safe hourly synchronization

Run this once in a RouterOS v7 terminal:

```routeros
/system scheduler remove [find where name="kubik-domain-filter-hourly"]
/system script remove [find where name="kubik-domain-filter-sync"]

/system script add name="kubik-domain-filter-sync" policy=ftp,read,write,test source={
    :local sourceUrl "https://domainfilter.kubik.gr/api/v1/obabisplatanos/mikrotik"
    :local targetFile "kubik-domain-filter-obabisplatanos.rsc"
    :do {
        :local result [/tool fetch url=$sourceUrl dst-path=$targetFile check-certificate=yes output=file as-value]
        :if (($result->"status") != "finished") do={ :error "download did not finish" }
        /import file-name=$targetFile verbose=yes dry-run
        /import file-name=$targetFile
        :log info "KUBIK-DOMAIN-FILTER:obabisplatanos sync completed"
    } on-error={
        :log error "KUBIK-DOMAIN-FILTER:obabisplatanos sync failed; existing rules retained"
    }
}

/system scheduler add name="kubik-domain-filter-hourly" \
    interval=1h start-time=00:05:00 \
    on-event="kubik-domain-filter-sync" \
    policy=ftp,read,write,test

/system script run "kubik-domain-filter-sync"
```

The file is downloaded and syntax-checked before it is imported. A fetch or dry-run failure never executes the replacement script, so the current rules remain active. RouterOS configuration imports are not transactional; keeping a router backup is still recommended for the unlikely case of a runtime import failure after a successful dry-run.

## Checks

```bash
npm run lint
npm run build
```

## Known limitations

This is practical Guest-network bandwidth control, not enterprise DPI, TLS interception or a parental-control guarantee.

- RouterOS matches the TLS SNI hostname, not full HTTPS URLs or page paths.
- `tls-host` may not match a fragmented TLS ClientHello.
- Encrypted Client Hello (ECH) can hide the hostname.
- Arbitrary DNS-over-HTTPS uses normal TCP 443 and cannot be blocked generically without also breaking websites.
- VPNs, proxies and encrypted tunnels can bypass domain filtering.
- QUIC/HTTP3 uses UDP 443. The generated block is optional because globally disabling it can affect performance or compatibility; when enabled it remains Guest-only.
- Service domains and delivery infrastructure change over time.
- Shared CDN domains must not be blocked indiscriminately.
- Blocking a known domain does not guarantee that every native application or stream is blocked.

## License

[MIT](LICENSE)
