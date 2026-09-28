import { createHash } from 'node:crypto';
import { Injectable, NotFoundException } from '@nestjs/common';
import { LOCATIONS, type LocationName } from './lists';

const DOMAIN_PATTERN =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// The TLS ClientHello is at the start of the connection; inspecting more bytes
// only makes unrelated packets traverse the whole chain.
const TLS_INSPECT_BYTES = '0-8192';

export interface BuiltLocation {
  domains: string[];
  domainsText: string;
  script: string;
  version: string;
}

@Injectable()
export class BlocklistService {
  // The lists are hardcoded, so each location is built once per instance
  // (once per cold start on serverless) and served from memory afterwards.
  private readonly cache = new Map<LocationName, BuiltLocation>();

  getDomains(location: string): string[] {
    return this.build(location).domains;
  }

  getDomainsText(location: string): string {
    return this.build(location).domainsText;
  }

  getMikrotikScript(location: string): string {
    return this.build(location).script;
  }

  getVersion(location: string): string {
    return this.build(location).version;
  }

  private build(location: string): BuiltLocation {
    const name = this.getLocationName(location);
    let built = this.cache.get(name);

    if (!built) {
      built = this.buildLocation(name);
      this.cache.set(name, built);
    }

    return built;
  }

  private buildLocation(name: LocationName): BuiltLocation {
    const config = LOCATIONS[name];
    const domains = [
      ...new Set(
        Object.values(config.groups)
          .flat()
          .map((domain) => this.normalizeDomain(domain)),
      ),
    ].sort();
    const body = this.buildScriptBody(name, config, domains);
    const version = createHash('sha256').update(body).digest('hex').slice(0, 16);

    return {
      domains,
      domainsText: `${domains.join('\n')}\n`,
      script: `# version: ${version}\n${body}`,
      version,
    };
  }

  private buildScriptBody(
    location: string,
    config: (typeof LOCATIONS)[LocationName],
    domains: string[],
  ): string {
    const filteringDomains = this.removeCoveredSubdomains(domains);
    const owner = `KUBIK-DOMAIN-FILTER:${location}`;
    const lines = [
      `# ${owner}`,
      '# RouterOS 6.49.8 long-term configuration.',
      '# Domain matching uses visible TLS SNI; this is not URL filtering or TLS interception.',
      '# The A/B chains keep the active blocklist in place until its replacement is complete.',
      '',
      ':do {',
      `  :local owner "${owner}"`,
      `  :local guestSubnet "${config.guestSubnet}"`,
      '  :local chainA "KUBIK-DF-A"',
      '  :local chainB "KUBIK-DF-B"',
      '  :local activeComment ($owner . ":jump-active")',
      '  :local nextComment ($owner . ":jump-next")',
      '  :local oldComment ($owner . ":jump-old")',
      '',
      '  /ip dns set allow-remote-requests=yes',
      '',
      ...this.ensureNatRule(
        `${owner}:dns-redirect-udp`,
        `chain=dstnat action=redirect protocol=udp src-address=${config.guestSubnet} dst-address-type=!local dst-port=53 to-ports=53`,
      ),
      ...this.ensureNatRule(
        `${owner}:dns-redirect-tcp`,
        `chain=dstnat action=redirect protocol=tcp src-address=${config.guestSubnet} dst-address-type=!local dst-port=53 to-ports=53`,
      ),
      '',
      ...this.ensureFilterRule(
        `${owner}:dns-input-udp`,
        `chain=input action=accept protocol=udp src-address=${config.guestSubnet} dst-port=53`,
      ),
      ...this.ensureFilterRule(
        `${owner}:dns-input-tcp`,
        `chain=input action=accept protocol=tcp src-address=${config.guestSubnet} dst-port=53`,
      ),
      ...this.ensureFilterRule(
        `${owner}:dns-wan-udp`,
        `chain=input action=drop protocol=udp in-interface=${config.wanInterface} dst-port=53`,
      ),
      ...this.ensureFilterRule(
        `${owner}:dns-wan-tcp`,
        `chain=input action=drop protocol=tcp in-interface=${config.wanInterface} dst-port=53`,
      ),
      '',
      ...this.ensureFilterRule(
        `${owner}:dot`,
        `chain=forward action=reject reject-with=tcp-reset protocol=tcp src-address=${config.guestSubnet} dst-port=853`,
      ),
      ...this.ensureFilterRule(
        `${owner}:doq`,
        `chain=forward action=drop protocol=udp src-address=${config.guestSubnet} dst-port=853`,
      ),
      // HTTP/3 carries no TCP SNI, so without this rule browsers bypass the filter.
      ...this.ensureFilterRule(
        `${owner}:quic`,
        `chain=forward action=drop protocol=udp src-address=${config.guestSubnet} dst-port=443`,
      ),
      // Replaces the former disabled ":quic-optional" rule.
      `  /ip firewall filter remove [find where comment="${owner}:quic-optional"]`,
      '',
      // FastTrack skips the firewall after the TCP handshake, before the ClientHello.
      '  :if ([:len [/ip firewall filter find where action=fasttrack-connection disabled=no]] > 0) do={',
      `    :log warning "${owner}: an enabled fasttrack-connection rule can bypass TLS filtering; exclude ${config.guestSubnet} from it"`,
      '  }',
      '',
      '  :local activeId [/ip firewall filter find where comment=$activeComment]',
      '  :local oldId [/ip firewall filter find where comment=$oldComment]',
      '  :local nextId [/ip firewall filter find where comment=$nextComment]',
      '  :if ([:len $activeId] = 0) do={',
      '    :if ([:len $oldId] > 0) do={',
      '      /ip firewall filter set $oldId comment=$activeComment',
      '    }',
      '    :if ([:len $nextId] > 0) do={ /ip firewall filter remove $nextId }',
      '  } else={',
      '    :if ([:len $oldId] > 0) do={ /ip firewall filter remove $oldId }',
      '    :if ([:len $nextId] > 0) do={ /ip firewall filter remove $nextId }',
      '  }',
      '',
      '  :set activeId [/ip firewall filter find where comment=$activeComment]',
      '  :local activeChain ""',
      '  :if ([:len $activeId] > 0) do={',
      '    :set activeChain [/ip firewall filter get $activeId jump-target]',
      '  }',
      '  :local c $chainA',
      '  :if ($activeChain = $chainA) do={ :set c $chainB }',
      '  /ip firewall filter remove [find where chain=$c]',
      '',
      // Rules carry no comment: they are owned by their dedicated chain, which
      // keeps the script and the router configuration small.
      ...filteringDomains.flatMap((domain) => [
        `  /ip firewall filter add chain=$c action=reject reject-with=tcp-reset tls-host=${domain}`,
        `  /ip firewall filter add chain=$c action=reject reject-with=tcp-reset tls-host=*.${domain}`,
      ]),
      '  /ip firewall filter add chain=$c action=return',
      '',
      `  /ip firewall filter add chain=forward action=jump jump-target=$c protocol=tcp src-address=$guestSubnet dst-port=443 connection-bytes=${TLS_INSPECT_BYTES} comment=$nextComment`,
      '  /ip firewall filter move [find where comment=$nextComment] 0',
      '',
      '  :set activeId [/ip firewall filter find where comment=$activeComment]',
      '  :if ([:len $activeId] > 0) do={',
      '    /ip firewall filter set $activeId comment=$oldComment',
      '  }',
      '  /ip firewall filter set [find where comment=$nextComment] comment=$activeComment',
      '  /ip firewall filter remove [find where comment=$oldComment]',
      '',
      '  :if ([:len $activeChain] > 0) do={',
      '    /ip firewall filter remove [find where chain=$activeChain]',
      '  }',
      '',
      `  :log info "${owner} synchronized (${domains.length} published domains, ${filteringDomains.length * 2} TLS rules)"`,
      '} on-error={',
      `  :log error "${owner} installation failed; active filtering chain retained"`,
      `  :error "${owner} installation failed"`,
      '}',
      '',
    ];

    return lines.join('\n');
  }

  // Stable rules are created once and never touched again, so a sync that
  // changes nothing does not rewrite the router configuration.
  private ensureNatRule(comment: string, rule: string): string[] {
    return [
      `  :if ([:len [/ip firewall nat find where comment="${comment}"]] = 0) do={`,
      `    /ip firewall nat add ${rule} comment="${comment}"`,
      `    /ip firewall nat move [find where comment="${comment}"] 0`,
      '  }',
    ];
  }

  private ensureFilterRule(comment: string, rule: string): string[] {
    return [
      `  :if ([:len [/ip firewall filter find where comment="${comment}"]] = 0) do={`,
      `    /ip firewall filter add ${rule} comment="${comment}"`,
      `    /ip firewall filter move [find where comment="${comment}"] 0`,
      '  }',
    ];
  }

  private removeCoveredSubdomains(domains: string[]): string[] {
    const domainSet = new Set(domains);

    return domains.filter((domain) => {
      const labels = domain.split('.');

      for (let index = 1; index < labels.length - 1; index += 1) {
        if (domainSet.has(labels.slice(index).join('.'))) {
          return false;
        }
      }

      return true;
    });
  }

  private getLocationName(location: string): LocationName {
    if (!Object.hasOwn(LOCATIONS, location)) {
      throw new NotFoundException('Location not found');
    }

    return location as LocationName;
  }

  private normalizeDomain(domain: string): string {
    const normalized = domain.trim().toLowerCase().replace(/\.$/, '');
    if (!DOMAIN_PATTERN.test(normalized)) {
      throw new Error(`Invalid hardcoded domain: ${domain}`);
    }
    return normalized;
  }
}
