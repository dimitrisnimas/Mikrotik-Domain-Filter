import { Injectable, NotFoundException } from '@nestjs/common';
import { LOCATIONS, type LocationName } from './lists';

const DOMAIN_PATTERN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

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
    const owner = `KUBIK-DOMAIN-FILTER:${location}`;
    const lines = [
      `# ${owner}`,
      '# RouterOS v7 configuration. Managed entries are replaced on every successful sync.',
      '# Domain matching uses TLS SNI; this is not URL filtering or TLS interception.',
      '',
      `/ip firewall nat remove [find where comment~"^${owner}"]`,
      `/ip firewall filter remove [find where comment~"^${owner}"]`,
      '',
      '/ip dns set allow-remote-requests=yes',
      '',
      `/ip firewall nat add chain=dstnat action=redirect protocol=udp src-address=${config.guestSubnet} dst-address-type=!local dst-port=53 to-ports=53 comment="${owner}:dns-redirect-udp"`,
      `/ip firewall nat move [find where comment="${owner}:dns-redirect-udp"] 0`,
      `/ip firewall nat add chain=dstnat action=redirect protocol=tcp src-address=${config.guestSubnet} dst-address-type=!local dst-port=53 to-ports=53 comment="${owner}:dns-redirect-tcp"`,
      `/ip firewall nat move [find where comment="${owner}:dns-redirect-tcp"] 0`,
      '',
      `/ip firewall filter add chain=input action=accept protocol=udp src-address=${config.guestSubnet} dst-port=53 comment="${owner}:dns-input-udp"`,
      `/ip firewall filter move [find where comment="${owner}:dns-input-udp"] 0`,
      `/ip firewall filter add chain=input action=accept protocol=tcp src-address=${config.guestSubnet} dst-port=53 comment="${owner}:dns-input-tcp"`,
      `/ip firewall filter move [find where comment="${owner}:dns-input-tcp"] 0`,
      `/ip firewall filter add chain=input action=drop protocol=udp in-interface=${config.wanInterface} dst-port=53 comment="${owner}:dns-wan-udp"`,
      `/ip firewall filter move [find where comment="${owner}:dns-wan-udp"] 0`,
      `/ip firewall filter add chain=input action=drop protocol=tcp in-interface=${config.wanInterface} dst-port=53 comment="${owner}:dns-wan-tcp"`,
      `/ip firewall filter move [find where comment="${owner}:dns-wan-tcp"] 0`,
      '',
      `/ip firewall filter add chain=forward action=reject reject-with=tcp-reset protocol=tcp src-address=${config.guestSubnet} dst-port=853 comment="${owner}:dot"`,
      `/ip firewall filter move [find where comment="${owner}:dot"] 0`,
      `/ip firewall filter add chain=forward action=drop protocol=udp src-address=${config.guestSubnet} dst-port=853 comment="${owner}:doq"`,
      `/ip firewall filter move [find where comment="${owner}:doq"] 0`,
      '',
      '# QUIC fallback rule (disabled)',
      `/ip firewall filter add chain=forward action=drop protocol=udp src-address=${config.guestSubnet} dst-port=443 disabled=yes comment="${owner}:quic-optional"`,
      `/ip firewall filter move [find where comment="${owner}:quic-optional"] 0`,
      '',
      ...domains.flatMap((domain) => [
        `/ip firewall filter add chain=forward action=reject reject-with=tcp-reset protocol=tcp src-address=${config.guestSubnet} dst-port=443 tls-host="${domain}" comment="${owner}:tls:${domain}"`,
        `/ip firewall filter move [find where comment="${owner}:tls:${domain}"] 0`,
        `/ip firewall filter add chain=forward action=reject reject-with=tcp-reset protocol=tcp src-address=${config.guestSubnet} dst-port=443 tls-host="*.${domain}" comment="${owner}:tls-wildcard:${domain}"`,
        `/ip firewall filter move [find where comment="${owner}:tls-wildcard:${domain}"] 0`,
      ]),
      '',
      `:log info "${owner} synchronized (${domains.length} domains)"`,
      '',
    ];

    return lines.join('\n');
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
