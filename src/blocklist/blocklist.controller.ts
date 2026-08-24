import { Controller, Get, Header, Param } from '@nestjs/common';
import { BlocklistService } from './blocklist.service';

@Controller(':location')
export class BlocklistController {
  constructor(private readonly blocklistService: BlocklistService) {}

  @Get('domains')
  @Header('Cache-Control', 'public, max-age=300')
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
  @Header('Cache-Control', 'public, max-age=300')
  getDomainsText(@Param('location') location: string): string {
    return this.blocklistService.getDomainsText(location);
  }

  @Get('mikrotik')
  @Header('Content-Type', 'text/plain; charset=utf-8')
  @Header('Cache-Control', 'public, max-age=300')
  getMikrotikScript(@Param('location') location: string): string {
    return this.blocklistService.getMikrotikScript(location);
  }
}

