import { OBABISPLATANOS_BLOCKLIST } from './obabisplatanos';

export const LOCATIONS = {
  obabisplatanos: {
    guestSubnet: '192.168.88.0/24',
    wanInterface: 'ether1',
    groups: OBABISPLATANOS_BLOCKLIST,
  },
} as const;

export type LocationName = keyof typeof LOCATIONS;

