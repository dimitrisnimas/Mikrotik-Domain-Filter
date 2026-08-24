import { EDPPI_DOMAINS } from './edppi';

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
  spotify: ['scdn.co', 'spotify.com', 'spotifycdn.com', 'spotifycdn.net'],
  soundcloud: ['sndcdn.com', 'soundcloud.com'],
  appleTv: [
    'play-edge.itunes.apple.com',
    'tv.apple.com',
    'uts-api.itunes.apple.com',
  ],
  crunchyroll: ['crunchyroll.com', 'crunchyrollcdn.com'],
  hboMax: ['hbomax.com', 'hbomaxcdn.com', 'max.com'],
  dazn: [
    'dazn-api.com',
    'dazn.com',
    'dazndn.com',
    'daznservices.com',
    'indazn.com',
  ],
  mubi: ['mubi.com', 'mubicdn.net'],

  youtube: [],
  piracy: EDPPI_DOMAINS,
} as const satisfies Record<string, readonly string[]>;
