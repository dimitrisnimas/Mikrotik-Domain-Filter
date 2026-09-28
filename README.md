# KUBIK Domain Filter

A deliberately small, read-only NestJS API that publishes centrally maintained domain blocklists and generates MikroTik RouterOS 6.49.8 long-term rules.

The first location is `obabisplatanos`. Its generated configuration restricts only the Guest network (`192.168.88.0/24`); the Private LAN (`192.168.2.0/24`) is not referenced or modified.

## Architecture

```text
domainfilter.kubik.gr
        |
        | HTTPS fetch every 12 hours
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
| `GET /api/v1/obabisplatanos/mikrotik` | Generated RouterOS 6.49.8 script (`text/plain`) |
| `GET /api/v1/obabisplatanos/version` | 16-character content hash of the script (`text/plain`) |

An unknown location returns `404 Not Found`.

Each location is built once per instance and served from memory. Responses send `s-maxage`, so on Vercel the CDN answers repeat requests without invoking the function. The `version` hash lets a router skip the ~145 KB download when nothing changed.

## Maintaining domains

Edit [`src/blocklist/lists/obabisplatanos.ts`](src/blocklist/lists/obabisplatanos.ts). Keep domains grouped by service and add only reviewed service-owned domains. The API normalizes case, removes duplicates and sorts the combined output.

Do not add shared CDN domains or guessed hostnames: blocking them may affect unrelated websites. The `youtube` group is currently empty. The `piracy` group uses the published [EDPPI block list](https://edppi.gr/decisions).

To add a location:

1. Create a list file under `src/blocklist/lists/`.
2. Import it and add one explicit entry to `LOCATIONS` in [`src/blocklist/lists/index.ts`](src/blocklist/lists/index.ts).
3. Set that location's Guest subnet and WAN interface.

No filenames are derived from URL input.

## RouterOS 6.49.8 filtering

The generated script:

- redirects only Guest UDP/TCP DNS traffic on port 53 to the MikroTik resolver;
- permits resolver access from the Guest subnet and blocks DNS access arriving from `ether1`;
- blocks Guest DNS-over-TLS on TCP 853 and DNS-over-QUIC on UDP 853;
- sends only the first 16 KB of Guest TCP 443 connections through a dedicated managed chain;
- rejects matching TCP 443 connections in that chain using RouterOS `tls-host` (TLS SNI);
- drops Guest UDP 443 so HTTP/3 clients fall back to TCP, where the SNI is visible;
- logs a warning if an enabled `fasttrack-connection` rule exists (see below);
- creates no forwarding or NAT rule for the Private LAN.

Every owned entry has a comment beginning with `KUBIK-DOMAIN-FILTER:obabisplatanos`. Unrelated administrator rules are never removed or modified. Stable DNS, DoT and QUIC rules are created once and left untouched on later imports. TLS rules carry no comment; they are owned by their dedicated `KUBIK-DF-A`/`KUBIK-DF-B` chain, which keeps the script and the router configuration small.

**FastTrack:** a `fasttrack-connection` rule (present in the default RouterOS firewall) bypasses the firewall right after the TCP handshake, before the TLS ClientHello, so `tls-host` would never match. Exclude the Guest subnet from that rule, for example by adding `src-address=!192.168.88.0/24 dst-address=!192.168.88.0/24` to it. The script does not edit rules it does not own and only logs a warning.

TLS rules are isolated in alternating `KUBIK-DF-A` and `KUBIK-DF-B` chains. An update first builds the inactive chain, then places one Guest-only TCP 443 jump at the beginning of `forward`, switches that jump to the completed chain and only then removes the previous chain. This keeps an existing blocklist active if construction of its replacement fails. The jump must remain before the default established/related accept rule because the TLS ClientHello is sent after the TCP connection has been established.

The `/domains` response is unchanged. In the generated firewall only, a child hostname is omitted when an existing root-domain exact and wildcard pair already covers it. This reduces redundant TLS rules without modifying the maintained data.

Review the generated configuration before first use:

```routeros
/tool fetch url="https://domainfilter.kubik.gr/api/v1/obabisplatanos/mikrotik" \
    dst-path="kubik-domain-filter-obabisplatanos.rsc" \
    keep-result=yes check-certificate=yes
/import file-name="kubik-domain-filter-obabisplatanos.rsc"
```

Back up the router configuration before the first import. Confirm that the Guest subnet is `192.168.88.0/24`, WAN is `ether1`, the router firewall already allows established/related traffic, and the router can resolve upstream DNS.

RouterOS 6.49.8 must have the issuing CA certificate in its certificate store for `check-certificate=yes` to succeed. Do not weaken this to an unchecked HTTPS download; import the required CA certificate on the router instead.

## Fail-safe 12-hour synchronization

Run this once in a RouterOS 6.49.8 terminal:

```routeros
/system scheduler remove [find where name="kubik-domain-filter-12h"]
/system script remove [find where name="kubik-domain-filter-sync"]

/system script add name="kubik-domain-filter-sync" policy=ftp,read,write,test source={
    :global kubikDfVersion
    :local baseUrl "https://domainfilter.kubik.gr/api/v1/obabisplatanos"
    :local targetFile "kubik-domain-filter-obabisplatanos.tmp.rsc"
    :do {
        :local remote ([/tool fetch url=($baseUrl . "/version") output=user as-value check-certificate=yes]->"data")
        :if ([:len $remote] = 0) do={ :error "empty version" }
        :if ($remote = $kubikDfVersion) do={
            :log info "KUBIK-DOMAIN-FILTER:obabisplatanos unchanged"
        } else={
            /file remove [find where name=$targetFile]
            /tool fetch url=($baseUrl . "/mikrotik") dst-path=$targetFile keep-result=yes check-certificate=yes
            :local downloadedFile [/file find where name=$targetFile]
            :if ([:len $downloadedFile] = 0) do={ :error "downloaded file not found" }
            :if ([/file get $downloadedFile size] = 0) do={ :error "downloaded file is empty" }
            /import file-name=$targetFile
            /file remove $downloadedFile
            :set kubikDfVersion $remote
            :log info "KUBIK-DOMAIN-FILTER:obabisplatanos sync completed"
        }
    } on-error={
        /file remove [find where name=$targetFile]
        :log error "KUBIK-DOMAIN-FILTER:obabisplatanos sync failed; existing rules retained"
    }
}

/system scheduler add name="kubik-domain-filter-12h" \
    interval=12h start-time=00:05:00 \
    on-event="kubik-domain-filter-sync" \
    policy=ftp,read,write,test

/system script run "kubik-domain-filter-sync"
```

The router fetches only the tiny `/version` response and downloads the script when the hash differs from the one stored in the global `kubikDfVersion` (lost on reboot, which just causes one extra import). This avoids rebuilding ~1,400 rules every 12 hours for nothing.

The API is not a runtime dependency for Guest Internet access. A failed fetch or empty download never runs the import, so the current rules remain active. RouterOS 6.49.8 does not provide a transactional import or the newer import dry-run behavior. The generated A/B chain switch therefore performs the practical safety function: it does not replace the active TLS chain until the new chain has been built. Keep a router backup before the first installation.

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
- This does not provide enterprise DPI and deliberately performs no TLS interception.
- QUIC/HTTP3 uses UDP 443. The generated block is Guest-only; clients fall back to TCP, which can be slightly slower.
- Service domains and delivery infrastructure change over time.
- Shared CDN domains must not be blocked indiscriminately.
- Blocking a known domain does not guarantee that every native application or stream is blocked.

## License

[MIT](LICENSE)
