export const OBABISPLATANOS_BLOCKLIST = {
  netflix: [
    'netflix.com',
    'nflxext.com',
    'nflximg.net',
    'nflxso.net',
    'nflxvideo.net',
  ],
  ertflix: ['ertflix.gr'],
  cosmoteTv: ['cosmotetv.gr', 'cosmotetvott.gr'],
  novaEon: ['eon.nova.gr', 'eon.tv'],
  disneyPlus: ['disneyplus.com'],
  primeVideo: ['primevideo.com'],
  twitch: ['twitch.tv'],

  youtube: [],
  piracy: [],
} as const satisfies Record<string, readonly string[]>;
