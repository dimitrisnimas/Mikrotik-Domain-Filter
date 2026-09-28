import { Controller, Get, Header, Param } from '@nestjs/common';
import { BlocklistService } from './blocklist.service';

// max-age is for browsers and routers; s-maxage lets the Vercel CDN answer
// without invoking the function. A new deployment replaces the cached copy.
const CACHE =
  'public, max-age=300, s-maxage=86400, stale-while-revalidate=86400';

@Controller(':location')
export class BlocklistController {
  constructor(private readonly blocklistService: BlocklistService) {}

  @Get('domains')
  @Header('Cache-Control', CACHE)
  getDomains(@Param('location') location: string): {
    location: string;
    domains: string[];
  } {
    return {
      location,
      domains: this.blocklistService.getDomains(location),
    };
  }

  @Get('domains.txt')
  @Header('Content-Type', 'text/plain; charset=utf-8')
  @Header('Cache-Control', CACHE)
  getDomainsText(@Param('location') location: string): string {
    return this.blocklistService.getDomainsText(location);
  }

  @Get('mikrotik')
  @Header('Content-Type', 'text/plain; charset=utf-8')
  @Header('Cache-Control', CACHE)
  getMikrotikScript(@Param('location') location: string): string {
    return this.blocklistService.getMikrotikScript(location);
  }

  @Get('version')
  @Header('Content-Type', 'text/plain; charset=utf-8')
  @Header('Cache-Control', CACHE)
  getVersion(@Param('location') location: string): string {
    return this.blocklistService.getVersion(location);
  }
}
