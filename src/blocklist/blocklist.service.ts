import { Injectable, NotFoundException } from '@nestjs/common';
import { LOCATIONS, type LocationName } from './lists';

const DOMAIN_PATTERN =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

@Injectable()
export class BlocklistService {
  getDomains(location: string): string[] {
    const config = this.getLocation(location);
    const domains = Object.values(config.groups).flat();

    return [...new Set(domains.map((domain) => this.normalizeDomain(domain)))].sort();
  }

  getDomainsText(location: string): string {
    return `${this.getDomains(location).join('\n')}\n`;
  }

  getMikrotikScript(location: string): string {
    const config = this.getLocation(location);
    const domains = this.getDomains(location);
    const filteringDomains = this.removeCoveredSubdomains(domains);
    const owner = `KUBIK-DOMAIN-FILTER:${location}`;
    const chainA = 'KUBIK-DF-A';
    const chainB = 'KUBIK-DF-B';
    const lines = [
      `# ${owner}`,
      '# RouterOS 6.49.8 long-term configuration.',
      '# Domain matching uses visible TLS SNI; this is not URL filtering or TLS interception.',
      '# The A/B chains keep the active blocklist in place until its replacement is complete.',
      '',
      ':do {',
      `  :local owner "${owner}"`,
      `  :local guestSubnet "${config.guestSubnet}"`,
      `  :local chainA "${chainA}"`,
      `  :local chainB "${chainB}"`,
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
      ...this.ensureFilterRule(
        `${owner}:quic-optional`,
        `chain=forward action=drop protocol=udp src-address=${config.guestSubnet} dst-port=443 disabled=yes`,
      ),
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
      '  :local targetChain $chainA',
      '  :if ($activeChain = $chainA) do={ :set targetChain $chainB }',
      '  :local targetPrefix ($owner . ":chain:" . $targetChain . ":")',
      '  /ip firewall filter remove [find where comment~("^" . $targetPrefix)]',
      '',
      ...filteringDomains.flatMap((domain, index) => [
        `  /ip firewall filter add chain=$targetChain action=reject reject-with=tcp-reset protocol=tcp src-address=$guestSubnet dst-port=443 tls-host="${domain}" comment=($targetPrefix . "${index + 1}-exact")`,
        `  /ip firewall filter add chain=$targetChain action=reject reject-with=tcp-reset protocol=tcp src-address=$guestSubnet dst-port=443 tls-host="*.${domain}" comment=($targetPrefix . "${index + 1}-wildcard")`,
      ]),
      '  /ip firewall filter add chain=$targetChain action=return comment=($targetPrefix . "return")',
      '',
      '  /ip firewall filter add chain=forward action=jump jump-target=$targetChain protocol=tcp src-address=$guestSubnet dst-port=443 connection-bytes=0-16384 comment=$nextComment',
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
      '    :local oldPrefix ($owner . ":chain:" . $activeChain . ":")',
      '    /ip firewall filter remove [find where comment~("^" . $oldPrefix)]',
      '  }',
      '',
      '  :foreach legacyId in=[/ip firewall filter find where comment~("^" . $owner . ":tls:")] do={',
      '    :if ([/ip firewall filter get $legacyId chain] = "forward") do={ /ip firewall filter remove $legacyId }',
      '  }',
      '  :foreach legacyId in=[/ip firewall filter find where comment~("^" . $owner . ":tls-wildcard:")] do={',
      '    :if ([/ip firewall filter get $legacyId chain] = "forward") do={ /ip firewall filter remove $legacyId }',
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

  private ensureNatRule(comment: string, rule: string): string[] {
    return [
      `  :if ([:len [/ip firewall nat find where comment="${comment}"]] = 0) do={`,
      `    /ip firewall nat add ${rule} comment="${comment}"`,
      '  }',
      `  /ip firewall nat move [find where comment="${comment}"] 0`,
    ];
  }

  private ensureFilterRule(comment: string, rule: string): string[] {
    return [
      `  :if ([:len [/ip firewall filter find where comment="${comment}"]] = 0) do={`,
      `    /ip firewall filter add ${rule} comment="${comment}"`,
      '  }',
      `  /ip firewall filter move [find where comment="${comment}"] 0`,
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

  private getLocation(location: string): (typeof LOCATIONS)[LocationName] {
    if (!Object.hasOwn(LOCATIONS, location)) {
      throw new NotFoundException('Location not found');
    }

    return LOCATIONS[location as LocationName];
  }

  private normalizeDomain(domain: string): string {
    const normalized = domain.trim().toLowerCase().replace(/\.$/, '');
    if (!DOMAIN_PATTERN.test(normalized)) {
      throw new Error(`Invalid hardcoded domain: ${domain}`);
    }
    return normalized;
  }
}
