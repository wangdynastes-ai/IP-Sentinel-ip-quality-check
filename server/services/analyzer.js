import { checkDnsbls, checkDnswl, checkMailspikeWl, resolveDomainToIPs, reverseDns } from './doh.js';
import { areFeedsWarm, areWave2AWarm, areWave2BWarm, areWave2CWarm, checkThreatFeeds } from './feeds.js';
import { bt, normalizeLang } from './i18n.js';
import { isIP, isIPv4, isIPv6 } from './ipUtils.js';
import {
  fetchAbuseIPDB,
  fetchFreeIpApi,
  fetchGeoJs,
  fetchIpApi,
  fetchIpApiIs,
  fetchIpInfo,
  fetchIpLocation,
  fetchIpQuery,
  fetchIPQS,
  fetchIpSb,
  fetchIpWhoIs,
  fetchPeeringDbAsn,
  fetchProxyCheck,
  fetchRipeAsnTopology,
  fetchRipeNetworkInfo,
  fetchRipeRpki,
  fetchRipeWhois,
  fetchSansIsc,
  fetchShodanInternetDB,
  fetchStopForumSpam,
  fetchVirusTotal,
} from './providers.js';

const CACHE_TTL_MS = 3 * 60 * 1000;
const reportCache = new Map();

const ANYCAST_ASNS = new Set([
  'AS13335', // Cloudflare
  'AS15169', // Google
  'AS19281', // Quad9
  'AS36692', // OpenDNS / Cisco Umbrella
  'AS54113', // Fastly
  'AS20940', // Akamai
  'AS16625', // Akamai
  'AS16509', // Amazon CloudFront / AWS
  'AS8075',  // Microsoft Edge
]);

export const KNOWN_PUBLIC_DNS_MAP = {
  // Google Public DNS
  '8.8.8.8': { vendor: 'Google Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver (DoH / DoT / UDP 53)' },
  '8.8.4.4': { vendor: 'Google Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver (DoH / DoT / UDP 53)' },
  '2001:4860:4860::8888': { vendor: 'Google Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver (IPv6)' },
  '2001:4860:4860::8844': { vendor: 'Google Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver (IPv6)' },
  // Cloudflare Public DNS
  '1.1.1.1': { vendor: 'Cloudflare Public DNS (1.1.1.1)', anycast: true, usage: 'Global Anycast Public DNS Resolver (DoH / DoT / UDP 53)' },
  '1.0.0.1': { vendor: 'Cloudflare Public DNS (1.1.1.1)', anycast: true, usage: 'Global Anycast Public DNS Resolver (DoH / DoT / UDP 53)' },
  '1.1.1.2': { vendor: 'Cloudflare Malware-Blocking DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver (Security Filter)' },
  '1.0.0.2': { vendor: 'Cloudflare Malware-Blocking DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver (Security Filter)' },
  '1.1.1.3': { vendor: 'Cloudflare Family DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver (Family Filter)' },
  '1.0.0.3': { vendor: 'Cloudflare Family DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver (Family Filter)' },
  '2606:4700:4700::1111': { vendor: 'Cloudflare Public DNS (1.1.1.1)', anycast: true, usage: 'Global Anycast Public DNS Resolver (IPv6)' },
  '2606:4700:4700::1001': { vendor: 'Cloudflare Public DNS (1.1.1.1)', anycast: true, usage: 'Global Anycast Public DNS Resolver (IPv6)' },
  // Quad9
  '9.9.9.9': { vendor: 'Quad9 Public DNS', anycast: true, usage: 'Global Anycast Security-Filtered Public DNS Resolver' },
  '149.112.112.112': { vendor: 'Quad9 Public DNS', anycast: true, usage: 'Global Anycast Security-Filtered Public DNS Resolver' },
  '9.9.9.10': { vendor: 'Quad9 Unsecured DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '9.9.9.11': { vendor: 'Quad9 ECS Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver (EDNS Client Subnet)' },
  '2620:fe::fe': { vendor: 'Quad9 Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver (IPv6)' },
  '2620:fe::9': { vendor: 'Quad9 Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver (IPv6)' },
  // Cisco OpenDNS
  '208.67.222.222': { vendor: 'Cisco OpenDNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '208.67.220.220': { vendor: 'Cisco OpenDNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '208.67.222.123': { vendor: 'Cisco OpenDNS FamilyShield', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '208.67.220.123': { vendor: 'Cisco OpenDNS FamilyShield', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  // Chinese & Regional Public DNS
  '223.5.5.5': { vendor: 'Alibaba Public DNS (AliDNS)', anycast: true, usage: 'Anycast Public DNS Resolver (DoH / DoT / UDP 53)' },
  '223.6.6.6': { vendor: 'Alibaba Public DNS (AliDNS)', anycast: true, usage: 'Anycast Public DNS Resolver (DoH / DoT / UDP 53)' },
  '2400:3200::1': { vendor: 'Alibaba Public DNS (AliDNS)', anycast: true, usage: 'Anycast Public DNS Resolver (IPv6)' },
  '2400:3200:baba::1': { vendor: 'Alibaba Public DNS (AliDNS)', anycast: true, usage: 'Anycast Public DNS Resolver (IPv6)' },
  '114.114.114.114': { vendor: '114DNS Public DNS', anycast: true, usage: 'Anycast Public DNS Resolver' },
  '114.114.115.115': { vendor: '114DNS Public DNS', anycast: true, usage: 'Anycast Public DNS Resolver' },
  '114.114.114.119': { vendor: '114DNS Security DNS', anycast: true, usage: 'Anycast Public DNS Resolver' },
  '114.114.115.119': { vendor: '114DNS Security DNS', anycast: true, usage: 'Anycast Public DNS Resolver' },
  '119.29.29.29': { vendor: 'DNSPod / Tencent Public DNS', anycast: true, usage: 'Anycast Public DNS Resolver (DoH / DoT / UDP 53)' },
  '119.28.28.28': { vendor: 'DNSPod / Tencent Public DNS', anycast: true, usage: 'Anycast Public DNS Resolver' },
  '182.254.116.116': { vendor: 'DNSPod / Tencent Public DNS', anycast: true, usage: 'Anycast Public DNS Resolver' },
  '180.76.76.76': { vendor: 'Baidu Public DNS', anycast: true, usage: 'Anycast Public DNS Resolver' },
  '1.2.4.8': { vendor: 'CNNIC SDNS', anycast: true, usage: 'Public DNS Resolver' },
  '210.2.4.8': { vendor: 'CNNIC SDNS', anycast: true, usage: 'Public DNS Resolver' },
  '101.101.101.101': { vendor: 'TWNIC Quad101 Public DNS', anycast: true, usage: 'Anycast Public DNS Resolver' },
  '101.102.103.104': { vendor: 'TWNIC Quad101 Public DNS', anycast: true, usage: 'Anycast Public DNS Resolver' },
  '168.95.1.1': { vendor: 'Chunghwa Telecom HiNet DNS', anycast: false, usage: 'Carrier Public DNS Resolver' },
  '168.95.192.1': { vendor: 'Chunghwa Telecom HiNet DNS', anycast: false, usage: 'Carrier Public DNS Resolver' },
  // Global Privacy / Security / Backbone DNS
  '94.140.14.14': { vendor: 'AdGuard Public DNS', anycast: true, usage: 'Global Anycast Ad-Blocking Public DNS Resolver' },
  '94.140.15.15': { vendor: 'AdGuard Public DNS', anycast: true, usage: 'Global Anycast Ad-Blocking Public DNS Resolver' },
  '94.140.14.140': { vendor: 'AdGuard Unfiltered DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '94.140.14.141': { vendor: 'AdGuard Unfiltered DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '76.76.2.0': { vendor: 'Control D Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '76.76.10.0': { vendor: 'Control D Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '45.90.28.0': { vendor: 'NextDNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '45.90.30.0': { vendor: 'NextDNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '185.228.168.9': { vendor: 'CleanBrowsing DNS', anycast: true, usage: 'Global Anycast Security Public DNS Resolver' },
  '185.228.169.9': { vendor: 'CleanBrowsing DNS', anycast: true, usage: 'Global Anycast Security Public DNS Resolver' },
  '77.88.8.8': { vendor: 'Yandex Public DNS', anycast: true, usage: 'Anycast Public DNS Resolver' },
  '77.88.8.1': { vendor: 'Yandex Public DNS', anycast: true, usage: 'Anycast Public DNS Resolver' },
  '4.2.2.1': { vendor: 'Lumen / Level3 Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '4.2.2.2': { vendor: 'Lumen / Level3 Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '4.2.2.3': { vendor: 'Lumen / Level3 Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '4.2.2.4': { vendor: 'Lumen / Level3 Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '4.2.2.5': { vendor: 'Lumen / Level3 Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '4.2.2.6': { vendor: 'Lumen / Level3 Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '8.26.56.26': { vendor: 'Comodo Secure DNS', anycast: true, usage: 'Public DNS Resolver' },
  '8.20.247.20': { vendor: 'Comodo Secure DNS', anycast: true, usage: 'Public DNS Resolver' },
  '64.6.64.6': { vendor: 'Neustar / Verisign Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  '64.6.65.6': { vendor: 'Neustar / Verisign Public DNS', anycast: true, usage: 'Global Anycast Public DNS Resolver' },
  // DNS Root Servers (A–M)
  '198.41.0.4': { vendor: 'A-Root DNS Server (Verisign)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '199.9.14.201': { vendor: 'B-Root DNS Server (USC-ISI)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '192.33.4.12': { vendor: 'C-Root DNS Server (Cogent)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '199.7.91.13': { vendor: 'D-Root DNS Server (UMD)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '192.203.230.10': { vendor: 'E-Root DNS Server (NASA)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '192.5.5.241': { vendor: 'F-Root DNS Server (ISC)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '192.112.36.4': { vendor: 'G-Root DNS Server (US DoD NIC)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '198.97.190.53': { vendor: 'H-Root DNS Server (ARL)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '192.36.148.17': { vendor: 'I-Root DNS Server (Netnod)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '192.58.128.30': { vendor: 'J-Root DNS Server (Verisign)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '193.0.14.129': { vendor: 'K-Root DNS Server (RIPE NCC)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '199.7.83.42': { vendor: 'L-Root DNS Server (ICANN)', anycast: true, usage: 'Internet Root DNS Nameserver' },
  '202.12.27.33': { vendor: 'M-Root DNS Server (WIDE)', anycast: true, usage: 'Internet Root DNS Nameserver' },
};

const CDN_ASNS = {
  AS13335: 'Cloudflare CDN / Edge',
  AS54113: 'Fastly CDN',
  AS20940: 'Akamai Edge CDN',
  AS16625: 'Akamai Edge CDN',
  AS32787: 'Akamai Prolexic / Edge',
  AS19551: 'Imperva / Incapsula CDN',
  AS200325: 'BunnyCDN',
  AS30148: 'Sucuri WAF / CDN',
  AS33438: 'StackPath / Highwinds CDN',
  AS20446: 'StackPath / Highwinds CDN',
  AS22822: 'Edgio / Limelight CDN',
  AS15133: 'Edgio / Edgecast CDN',
  AS30081: 'CacheFly CDN',
  AS23724: 'Wangsu / ChinaNetCenter CDN',
  AS133774: 'Wangsu / ChinaNetCenter CDN',
};

const PLATFORM_ASNS = {
  AS36459: 'GitHub',
  AS15169: 'Google',
  AS32934: 'Meta / Facebook',
  AS714: 'Apple',
  AS13414: 'X (Twitter)',
  AS62041: 'Telegram',
  AS62014: 'Telegram',
  AS59930: 'Telegram',
  AS2906: 'Netflix Open Connect',
  AS14907: 'Wikimedia Foundation',
  AS32590: 'Valve / Steam',
  AS55967: 'Baidu',
  AS38365: 'Baidu',
  AS396986: 'ByteDance / TikTok',
  AS138699: 'ByteDance',
  AS19679: 'Dropbox',
  AS22843: 'Discord',
};

const CDN_PTR_RE = /\b(cloudfront\.net|akamaitechnologies\.com|edgekey\.net|edgesuite\.net|fastly\.net|b-cdn\.net|incapdns\.net|cdn77\.org)\b/i;
const PUBLIC_DNS_PTR_RE = /^(dns\d*|public\d*|resolver\d*|doh\d*|dot\d*|one\.one\.one\.one)\./i;
const PUBLIC_DNS_TEXT_RE = /\b(public[\s-]*dns|dns[\s-]*resolver|root-servers\.net|alidns|114dns|opendns|quad9|adguard-dns|nextdns|cleanbrowsing)\b/i;
const ISP_INFRA_PTR_RE = /^(ns\d*[a-z]?|dns\d*|mx\d*|mail\d*|smtp\d*|gw\d*|core\d*|border\d*|router\d*|pe\d*|cr\d*|ae\d+|xe-\d|et-\d|be\d+)\./i;

// Tier-1: Dedicated commercial VPN, enterprise SASE proxy, residential-proxy & privacy-hosting ASNs (70+)
export const COMMERCIAL_VPN_ASNS = {
  // Major Commercial VPN Providers
  AS198093: 'Mullvad VPN',
  AS39351: 'Mullvad VPN (31173 Services)',
  AS209103: 'ProtonVPN',
  AS206092: 'ProtonVPN (Security Firewall)',
  AS62371: 'ProtonVPN',
  AS136787: 'NordVPN (TEFINCOM)',
  AS401115: 'Nord Security / NordVPN',
  AS212238: 'Datacamp / Commercial VPN',
  AS60068: 'Datacamp / Commercial VPN',
  AS212083: 'ExpressVPN',
  AS399629: 'Surfshark VPN',
  AS209854: 'Surfshark VPN',
  AS51852: 'Private Layer / AirVPN',
  AS208294: 'AirVPN',
  AS202425: 'IP Volume / Commercial VPN',
  AS206264: 'Amarutu / CyberGhost VPN',
  AS394711: 'Limenet / Commercial VPN',
  AS46562: 'Private Internet Access (LTM)',
  AS397423: 'PureVPN (GZ Systems)',
  AS39572: 'VyprVPN (Golden Frog)',
  AS199883: 'VyprVPN (Golden Frog)',
  AS394161: 'Opera VPN (SurfEasy)',
  AS30633: 'Hotspot Shield / AnchorFree',
  AS396507: 'Aura / Hotspot Shield / TunnelBear VPN',
  AS205016: 'HideMyAss / Privax VPN',
  AS396356: 'Maxihost / Commercial VPN',
  AS147049: 'PacketHub / Commercial VPN',
  AS394089: 'Windscribe VPN',
  AS212109: 'Windscribe VPN',
  AS206924: 'OVPN',
  AS209847: 'AzireVPN',
  AS43317: 'Hide.me VPN (eVenture)',
  AS40627: 'TorGuard / VPNetworks',
  AS40021: 'Astrill VPN',
  AS210743: 'IVPN',
  AS212913: 'PrivateVPN',
  AS62217: 'VPN.ac',
  AS49304: 'Perfect Privacy VPN',
  AS22612: 'FastVPN / Namecheap',
  AS208677: 'Mozilla / Commercial VPN',
  // Enterprise Cloud Proxy & SASE Gateways
  AS62044: 'Zscaler Cloud Proxy',
  AS22616: 'Zscaler Cloud Proxy',
  AS53444: 'Zscaler Cloud Proxy',
  AS14794: 'Netskope Cloud Proxy',
  AS396073: 'Netskope Cloud Proxy',
  AS394380: 'Palo Alto Prisma Access',
  AS13150: 'Cato Networks SASE',
  AS36040: 'Forcepoint Cloud Proxy',
  AS395747: 'Cloudflare Zero Trust / Gateway',
  AS209242: 'Cloudflare Spectrum / Proxy',
  // Commercial Proxy Networks (Datacenter & Residential Proxy Brokers)
  AS398324: 'Bright Data / Luminati Proxy',
  AS399471: 'Bright Data Proxy Network',
  AS211252: 'Oxylabs / Smartproxy Network',
  AS213035: 'Decodo / Smartproxy Network',
  AS207137: 'Webshare Proxy Network',
  AS398705: 'NetNut Proxy Network',
  AS211748: 'IPRoyal Proxy Network',
  AS214943: 'SOAX Proxy Network',
  AS396362: 'Rayobyte / BlazingSEO Proxy',
  AS210558: 'ProxyRack Network',
  AS209605: 'Proxy-Cheap / UAB Hosting',
  // Privacy / Bulletproof / VPN-Dedicated Hosters
  AS210644: 'AEZA / VPN Hosting',
  AS44477: 'Stark Industries / VPN Hosting',
  AS207713: 'Njalla Privacy Hosting',
  AS50613: '1984 Privacy Hosting',
  AS200651: 'FlokiNET Privacy Hosting',
  AS210083: 'Privex Privacy Hosting',
  AS203020: 'HostRoyale / Proxy Hosting',
  AS11878: 'Tzulo / VPN Hosting',
  AS212027: 'Privacy / VPN Hosting',
  AS49453: 'Global Layer / Leased Proxy Hosting',
  AS50673: 'Serverius / Proxy Hosting',
};

// Tier-1.5: Ultra-high-density VPN reseller, airport & stealth proxy VPS ASNs (strict scrutiny)
export const ULTRA_PROXY_VPS_ASNS = new Set([
  'AS9009',  // M247 (heavily used by Nord/Proton/Surfshark/ExpressVPN)
  'AS25820', // IT7 / BandwagonHost
  'AS906',   // DMIT
  'AS54574', // DMIT
  'AS36352', // ColoCrossing / RackNerd
  'AS53667', // FranTech / BuyVM
  'AS57695', // Misaka Network
  'AS149593', // Hytron
  'AS54203', // GreenCloud
  'AS62240', // Clouvider
  'AS49981', // WorldStream
  'AS200019', // Alexhost
  'AS43350', // NForce
  'AS21859', // Zenlayer
  'AS46844', // Sharktech
  'AS40676', // Psychz
  'AS56630', // Melbicom
  'AS60781', // LeaseWeb NL
  'AS16265', // LeaseWeb
  'AS28753', // LeaseWeb DE
  'AS199524', // G-Core
  'AS49505', // Selectel
  'AS20473', // Vultr / Choopa
  'AS47583', // Hostinger International
  'AS204915', // Hostinger
  'AS60404', // Liteserver
  'AS59795', // Hosting4Real
  'AS44050', // Petersburg Internet Network / PIN
  'AS58061', // Scalaxy
  'AS62904', // Eonix / IP Broker VPS
  'AS20278', // Nexeon
  'AS35913', // DediPath / Colocation
  'AS397373', // FiberState
  'AS138915', // Kaopu Cloud
  'AS141039', // Akari Networks
  'AS135377', // UCloud Intl
  'AS209588', // FlyServers / VPS
  'AS44812', // IPServer
]);

// Proxy-heavy upstream transit ASNs used to unmask unknown/obscure stub ASNs via RIPEstat BGP topology
export const PROXY_HEAVY_UPSTREAM_ASNS = new Set([
  'AS9009',   // M247
  'AS3223',   // Voxility
  'AS396998', // Path Network
  'AS62240',  // Clouvider
  'AS21859',  // Zenlayer
  'AS44477',  // Stark Industries
  'AS210644', // AEZA
  'AS212238', // Datacamp
  'AS60068',  // Datacamp
  'AS137409', // GSL Networks
  'AS49453',  // Global Layer
  'AS50673',  // Serverius
  'AS53667',  // FranTech / BuyVM
  'AS202425', // IP Volume
  'AS36352',  // ColoCrossing
  'AS46844',  // Sharktech
  'AS40676',  // Psychz
  'AS147049', // PacketHub
  'AS49981',  // WorldStream
  'AS62904',  // Eonix
]);

// Tier-2: High-tunnel-density mainstream VPS / Cloud ASNs (corroborated with PTR/port/broadcast/subnet signals)
export const HIGH_TUNNEL_VPS_ASNS = new Set([
  'AS63949', // Akamai / Linode
  'AS14061', // DigitalOcean
  'AS24940', // Hetzner
  'AS16276', // OVH
  'AS51167', // Contabo
  'AS31898', // Oracle Cloud
  'AS45102', // Alibaba Cloud International
  'AS132203', // Tencent Cloud International
  'AS16509', // AWS EC2 / Lightsail
  'AS14618', // AWS
  'AS396982', // Google Cloud (GCP)
  'AS8075',  // Microsoft Azure
  'AS12876', // Scaleway
  'AS140292', // ClawCloud / Intl VPS
  'AS136907', // Huawei Cloud International
  'AS202018', // UpCloud
  'AS197540', // Netcup
  'AS24961', // myLoc
  'AS9370',  // Sakura Internet JP
  'AS9371',  // Sakura Internet JP
  'AS7506',  // GMO Internet JP
  'AS139341', // ACE / Alibaba SG
]);

// Authoritative B2B Transit / Wholesale / IP-Broker / Carrier-Backbone ASNs (NOT consumer home broadband)
export const TRANSIT_WHOLESALE_ASNS = {
  AS174: 'Cogent Communications (Transit / Wholesale)',
  AS6939: 'Hurricane Electric (Transit / Tunnelbroker)',
  AS3257: 'GTT Communications (Tier-1 Transit)',
  AS1299: 'Arelion / Telia Carrier (Tier-1 Transit)',
  AS2914: 'NTT Global IP Network (Tier-1 Transit)',
  AS3491: 'PCCW Global (Wholesale Transit)',
  AS6461: 'Zayo Bandwidth (Transit / Fiber Wholesale)',
  AS3356: 'Lumen / Level3 (Tier-1 Transit)',
  AS6453: 'Tata Communications (Wholesale Transit)',
  AS9002: 'RETN (Wholesale Transit)',
  AS3223: 'Voxility (DDoS Mitigation / Hosting Transit)',
  AS396998: 'Path Network (Anycast / Transit)',
  AS6762: 'Telecom Italia Sparkle (Wholesale Transit)',
  AS12956: 'Telxius (Wholesale Transit)',
  AS8220: 'Colt Technology Services (Enterprise / Transit)',
  AS137409: 'GSL Networks (Wholesale / Hosting Transit)',
  AS3258: 'xTom (Hosting / Transit)',
  AS35916: 'Multacom (Colocation / Transit)',
  AS5511: 'Orange OpenTransit (Wholesale Transit)',
  AS4637: 'Telstra Global (Wholesale Transit)',
  AS7473: 'Singtel Global Transit',
};

// Verified Major Consumer Home-Broadband Residential ISP ASNs (130+ Global Consumer ISPs)
export const VERIFIED_RESIDENTIAL_ISP_ASNS = new Set([
  // North America
  'AS7922', 'AS7015', 'AS33651', 'AS33659', 'AS7018', 'AS701', 'AS20115', 'AS20001', 'AS10796',
  'AS11426', 'AS11427', 'AS12271', 'AS33363', 'AS22773', 'AS5650', 'AS209', 'AS22561', 'AS16591',
  'AS14593', 'AS6128', 'AS11351', 'AS11492', 'AS19108', 'AS30036', 'AS812', 'AS577', 'AS855',
  'AS852', 'AS6327', 'AS5769', 'AS13768',
  // Europe
  'AS2856', 'AS5400', 'AS5089', 'AS5607', 'AS13285', 'AS6871', 'AS5378', 'AS3320', 'AS3209',
  'AS31334', 'AS6805', 'AS8881', 'AS6802', 'AS13184', 'AS3215', 'AS12322', 'AS15557', 'AS5410',
  'AS3303', 'AS1136', 'AS9143', 'AS6830', 'AS33915', 'AS15435', 'AS5432', 'AS3352', 'AS12479',
  'AS6739', 'AS15704', 'AS3269', 'AS12874', 'AS30722', 'AS1267', 'AS3301', 'AS2119', 'AS29695',
  'AS1257', 'AS3292', 'AS16086', 'AS1759', 'AS6667', 'AS8422', 'AS8447', 'AS13030', 'AS5617',
  'AS12741', 'AS8708', 'AS3243', 'AS2860', 'AS6799', 'AS9121', 'AS34984', 'AS12389', 'AS3216',
  // Asia-Pacific
  'AS4713', 'AS2516', 'AS17676', 'AS2527', 'AS17511', 'AS4716', 'AS2497', 'AS18126', 'AS4766',
  'AS9318', 'AS3786', 'AS3462', 'AS9924', 'AS18182', 'AS4780', 'AS9269', 'AS4760', 'AS9304',
  'AS3758', 'AS4657', 'AS17547', 'AS4788', 'AS9930', 'AS9299', 'AS4775', 'AS132199', 'AS17974',
  'AS7713', 'AS45629', 'AS7470', 'AS131445', 'AS45899', 'AS7552', 'AS18403', 'AS1221', 'AS7474',
  'AS7545', 'AS4764', 'AS9500', 'AS4771', 'AS4134', 'AS4812', 'AS4837', 'AS17621', 'AS17623',
  'AS17816', 'AS9808', 'AS56040', 'AS56041', 'AS56046', 'AS56048', 'AS55836', 'AS24560', 'AS9829',
  'AS133982',
  // Latin America & Middle East / Africa
  'AS26599', 'AS28573', 'AS7738', 'AS8151', 'AS7303', 'AS22927', 'AS22047', 'AS7418', 'AS3816',
  'AS6147', 'AS39891', 'AS25019', 'AS5384', 'AS15802', 'AS8781', 'AS8551', 'AS5713',
]);

function isKnownCatalogAsn(asn) {
  if (!asn) return false;
  return Boolean(
    COMMERCIAL_VPN_ASNS[asn] ||
      ULTRA_PROXY_VPS_ASNS.has(asn) ||
      HIGH_TUNNEL_VPS_ASNS.has(asn) ||
      TRANSIT_WHOLESALE_ASNS[asn] ||
      CDN_ASNS[asn] ||
      PLATFORM_ASNS[asn] ||
      VERIFIED_RESIDENTIAL_ISP_ASNS.has(asn)
  );
}

const SELF_REPORTED_RES_PTR_RE = /\b(dsl|adsl|vdsl|cable|fiber|ftth|broadband|dynamic|dyn|dhcp|res|residential|home|cpe|pool|client)\b/i;
const SELF_REPORTED_RES_RDAP_RE = /\b(residential|home\s*broadband|ftth|adsl|home-pool|res-pool|consumer\s*broadband)\b/i;
const IP_BROKER_LEASE_RE = /\b(ipxo|heficed|larus|prefixx|global\s*layer|serverius|datapacket|eonix|sub-allocated|reassigned|lir-partitioned|leased|rented|ip\s*broker)\b/i;
const HOSTING_ORG_EXTENDED_RE = /\b(hosting|datacenter|data\s*center|colocation|colo\b|vps|cloud|server|servers|dedicated|bare\s*metal|rack|idc|virtual\s*private|network\s*solutions|digital\s*infrastructure|internet\s*services\s*llc|web\s*services|compute|layer\s*hosting|ipxo|heficed|larus|serverius|datapacket)\b/i;

const KNOWN_CLOUD_PROVIDERS = [
  { name: 'Amazon AWS', pattern: /\b(amazon|aws|ec2|cloudfront)\b/i, asns: ['AS16509', 'AS14618'] },
  { name: 'Google Cloud (GCP)', pattern: /\b(google cloud|googleusercontent|gcp)\b/i, asns: ['AS396982'] },
  { name: 'Microsoft Azure', pattern: /\b(microsoft|azure)\b/i, asns: ['AS8075'] },
  { name: 'Akamai / Linode', pattern: /\b(linode|akamai)\b/i, asns: ['AS63949', 'AS20940'] },
  { name: 'DigitalOcean', pattern: /\bdigitalocean\b/i, asns: ['AS14061'] },
  { name: 'Vultr / Choopa', pattern: /\b(vultr|choopa|constant company)\b/i, asns: ['AS20473'] },
  { name: 'Hetzner Online', pattern: /\bhetzner\b/i, asns: ['AS24940'] },
  { name: 'OVHcloud', pattern: /\bovh\b/i, asns: ['AS16276'] },
  { name: 'Oracle Cloud (OCI)', pattern: /\boracle\b/i, asns: ['AS31898'] },
  { name: 'Alibaba Cloud', pattern: /\b(alibaba|aliyun|alicloud)\b/i, asns: ['AS45102', 'AS37963'] },
  { name: 'Tencent Cloud', pattern: /\b(tencent|qcloud)\b/i, asns: ['AS132203', 'AS45090'] },
  { name: 'Cloudflare', pattern: /\bcloudflare\b/i, asns: ['AS13335'] },
  { name: 'Cloudflare WARP', pattern: /\bcloudflare\s*warp\b/i, asns: [] },
  { name: 'Apple iCloud Private Relay', pattern: /\b(icloud.*relay|mask\.icloud|mask-h2\.icloud|icloud-content)\b/i, asns: [] },
  { name: 'Starlink', pattern: /\b(starlink|spacex)\b/i, asns: ['AS14593'] },
  { name: 'M247 / Datacamp', pattern: /\b(m247|datacamp|cdn77)\b/i, asns: ['AS9009', 'AS212238', 'AS60068'] },
  { name: 'LeaseWeb', pattern: /\bleaseweb\b/i, asns: ['AS60781', 'AS16265'] },
  { name: 'Contabo', pattern: /\bcontabo\b/i, asns: ['AS51167'] },
  { name: 'BandwagonHost / IT7', pattern: /\b(it7|bandwagon|bwh)\b/i, asns: ['AS25820'] },
  { name: 'Huawei Cloud', pattern: /\bhuawei\s*cloud\b/i, asns: ['AS136907'] },
  { name: 'Quad9', pattern: /\bquad9\b/i, asns: ['AS19281'] },
  { name: 'Cisco OpenDNS', pattern: /\bopendns\b/i, asns: ['AS36692'] },
  { name: 'Fastly', pattern: /\bfastly\b/i, asns: ['AS54113'] },
  { name: 'GitHub', pattern: /\bgithub\b/i, asns: ['AS36459'] },
  { name: 'Google', pattern: /\bgoogle\b/i, asns: ['AS15169'] },
];

const DATACENTER_KEYWORDS = [
  'amazon', 'aws', 'google cloud', 'microsoft', 'azure', 'digitalocean', 'vultr',
  'linode', 'akamai', 'hetzner', 'ovh', 'choopa', 'datacamp', 'm247', 'leaseweb',
  'contabo', 'scaleway', 'oracle', 'alibaba', 'aliyun', 'tencent cloud', 'huawei cloud',
  'ucloud', 'bandwagon', 'it7', 'racknerd', 'buyvm', 'frantech', 'colocrossing',
  'psychz', 'zenlayer', 'softlayer', 'ibm cloud', 'hosting', 'datacenter',
  'data center', 'server', 'vps', 'vds', 'cloud', 'cdn', 'dedicated', 'colocation', 'isp-host',
  'rechenzentrum', 'hebergement', 'baremetal', '机房', '数据中心', '云服务器', '機房', 'データセンター', 'ホスティング',
];

const RESIDENTIAL_KEYWORDS = [
  'chinanet', 'china telecom', 'china unicom', 'china mobile', 'cmcc', 'comcast',
  'xfinity', 'verizon', 'at&t', 'att ', 'charter', 'spectrum', 'cox communications',
  'deutsche telekom', 'vodafone', 'orange', 'telefonica', 'bt group', 'virgin media',
  'sky broadband', 'ntt communications', 'kddi', 'softbank bb', 'kt corp', 'sk broadband',
  'lg uplus', 'chunghwa', 'hinet', 'telstra', 'rogers', 'bell canada', 'telus',
  'free sas', 'sfr', 'swisscom', 'kpn', 'ziggo', 'proximus', 'starlink', 'rostelecom',
  'turk telekom', 'superonline', 'singnet', 'starhub', 'aussie broadband', 'optus',
  'spark nz', 'pldt', 'telkom indonesia', 'vnpt', 'viettel', 'fpt telecom', 'telmex',
  'hikari', 'glasfaser', 'bredband', 'kabel deutschland', 'residential',
  'broadband', 'fiber', 'ftth', 'adsl', 'vdsl', 'cable', 'home', '宽带', '寬頻', '光回線',
];

const MOBILE_KEYWORDS = [
  't-mobile', 'verizon wireless', 'at&t mobility', 'vodafone mobile', 'china mobile',
  'docomo', 'au by kddi', 'softbank mobile', 'cellular', 'wireless', '4g', '5g', 'lte', 'gprs', 'mobile',
];

const EDUCATION_KEYWORDS = [
  'university', 'college', 'institute', 'school', 'academy', 'cernet', 'education', 'research network',
];

const VPN_PTR_KEYWORDS = [
  'vpn', 'tor', 'exit', 'proxy', 'socks', 'relay', 'mullvad', 'nordvpn', 'expressvpn',
  'proton', 'surfshark', 'pia', 'cyberghost', 'windscribe', 'warp', 'wireguard', 'openvpn',
  'ivpn', 'airvpn', 'hidemyass', 'privateinternetaccess', 'mask.icloud', 'purevpn',
  'vyprvpn', 'tunnelbear', 'hide.me', 'zscaler', 'netskope', 'brightdata', 'luminati',
  'oxylabs', 'smartproxy', 'v2ray', 'xray', 'trojan', 'hysteria', 'shadowsocks',
];

// Shodan hostnames that clearly indicate a proxy/VPN endpoint (used to avoid treating them as a legitimate web identity)
const SHODAN_HOSTNAME_PROXY_RE = /\b(vpn|tor|proxy|socks|socks5|mullvad|nordvpn|expressvpn|protonvpn|surfshark|wireguard|openvpn|ivpn|airvpn|hidemyass|tunnelbear|zscaler|netskope|brightdata|luminati|oxylabs|smartproxy|v2ray|xray|trojan|hysteria|shadowsocks|tunnel)\b/i;

const GENERIC_VPS_PTR_RE = /\b(linodeusercontent|vultrusercontent|compute\.amazonaws|googleusercontent|digitalocean|contaboserver|hetzner|ovh\.net|kimsufi|ip-\d+-\d+|vps\d*\.|cloudserver|staticip|dynamicip|your-server\.de|host\.secureserver|members\.linode|ec2-\d+|bc\.googleusercontent)\b/i;

const RISKY_PORTS = {
  21: { service: 'FTP', risky: true },
  22: { service: 'SSH', risky: false },
  23: { service: 'Telnet', risky: true },
  25: { service: 'SMTP', risky: false },
  53: { service: 'DNS', risky: false },
  80: { service: 'HTTP', risky: false },
  110: { service: 'POP3', risky: false },
  135: { service: 'MSRPC', risky: true },
  139: { service: 'NetBIOS', risky: true },
  443: { service: 'HTTPS', risky: false },
  445: { service: 'SMB', risky: true },
  500: { service: 'IPSec/IKE', risky: false, vpn: true },
  1080: { service: 'SOCKS5 Proxy', risky: true, proxy: true },
  1081: { service: 'SOCKS Proxy', risky: true, proxy: true },
  1194: { service: 'OpenVPN', risky: false, vpn: true },
  1433: { service: 'MSSQL', risky: true },
  1701: { service: 'L2TP VPN', risky: false, vpn: true },
  1723: { service: 'PPTP VPN', risky: true, vpn: true },
  2053: { service: 'TLS Tunnel/Alt', risky: false, tunnel: true },
  2083: { service: 'TLS Tunnel/Alt', risky: false, tunnel: true },
  2087: { service: 'TLS Tunnel/Alt', risky: false, tunnel: true },
  2096: { service: 'TLS Tunnel/Alt', risky: false, tunnel: true },
  3128: { service: 'Squid HTTP Proxy', risky: true, proxy: true },
  3129: { service: 'HTTP Proxy', risky: true, proxy: true },
  3306: { service: 'MySQL', risky: true },
  3389: { service: 'RDP', risky: true },
  4433: { service: 'TLS/VPN Tunnel', risky: false, tunnel: true },
  4500: { service: 'IPSec NAT-T', risky: false, vpn: true },
  5432: { service: 'PostgreSQL', risky: true },
  5555: { service: 'SoftEther VPN', risky: false, vpn: true },
  5900: { service: 'VNC', risky: true },
  6379: { service: 'Redis', risky: true },
  7890: { service: 'Clash HTTP Proxy', risky: true, proxy: true },
  7891: { service: 'Clash SOCKS Proxy', risky: true, proxy: true },
  8080: { service: 'HTTP-Alt', risky: false },
  8118: { service: 'Privoxy Proxy', risky: true, proxy: true },
  8388: { service: 'Shadowsocks', risky: true, proxy: true },
  8389: { service: 'Shadowsocks', risky: true, proxy: true },
  8443: { service: 'HTTPS-Alt / Tunnel', risky: false, tunnel: true },
  8880: { service: 'Proxy / Alt-HTTP', risky: false, tunnel: true },
  8888: { service: 'HTTP-Alt', risky: false },
  9000: { service: 'Tunnel / App Port', risky: false, tunnel: true },
  9001: { service: 'Tor ORPort', risky: true, tor: true },
  9030: { service: 'Tor DirPort', risky: true, tor: true },
  9050: { service: 'Tor SOCKS', risky: true, tor: true },
  9200: { service: 'Elasticsearch', risky: true },
  10086: { service: 'V2Ray / Tunnel Port', risky: false, tunnel: true },
  10808: { service: 'V2Ray/Xray SOCKS', risky: true, proxy: true },
  10809: { service: 'V2Ray/Xray HTTP', risky: true, proxy: true },
  27017: { service: 'MongoDB', risky: true },
  51820: { service: 'WireGuard VPN', risky: false, vpn: true },
  54321: { service: '3x-ui / x-ui Panel', risky: true, tunnel: true },
  65432: { service: 'Proxy Panel / Tunnel', risky: false, tunnel: true },
};

// Strict per-service geo-unsupported / sanctioned region sets -> score forced to 0% & marked Region Unsupported
const SERVICE_UNSUPPORTED_REGIONS = {
  openai: new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'SY', 'CU', 'VE', 'AF']),
  claude: new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'SY', 'CU', 'VE', 'AF']),
  google: new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'SY', 'CU']),
  tiktok: new Set(['CN', 'HK', 'IN', 'KP', 'IR', 'SY', 'CU', 'AF', 'RU']),
  netflix: new Set(['CN', 'KP', 'SY', 'RU']),
  payment: new Set(['KP', 'IR', 'SY', 'CU', 'RU', 'BY', 'AF', 'SD', 'SS', 'SO', 'YE', 'LY']),
  ecommerce: new Set(['KP', 'IR', 'SY', 'CU', 'RU', 'BY', 'SD']),
  smtp: new Set(['KP', 'SY']),
};

// Parse an IPv6 address into 8 numeric hextets (null when unparseable).
function parseIpv6Hextets(input) {
  const raw = String(input || '').toLowerCase();
  if (!raw.includes(':')) return null;
  const halves = raw.split('::');
  if (halves.length > 2) return null;
  const parsePart = (part) => {
    if (!part) return [];
    const out = [];
    const tokens = part.split(':');
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (i === tokens.length - 1 && tok.includes('.')) {
        if (!isIPv4(tok)) return null;
        const nums = tok.split('.').map(Number);
        out.push(((nums[0] << 8) | nums[1]).toString(16), ((nums[2] << 8) | nums[3]).toString(16));
      } else if (/^[0-9a-f]{1,4}$/.test(tok)) {
        out.push(tok);
      } else {
        return null;
      }
    }
    return out;
  };
  const head = parsePart(halves[0]);
  const tail = halves.length === 2 ? parsePart(halves[1]) : [];
  if (!head || !tail) return null;
  let groups;
  if (halves.length === 2) {
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return null;
    groups = [...head, ...Array(missing).fill('0'), ...tail];
  } else {
    if (head.length !== 8) return null;
    groups = head;
  }
  return groups.map((g) => parseInt(g, 16));
}

export function checkSpecialIp(ip) {
  if (isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b, c] = parts;
    if (a === 10) return { special: true, label: 'RFC 1918 私有局域网 (10.0.0.0/8)' };
    if (a === 172 && b >= 16 && b <= 31) return { special: true, label: 'RFC 1918 私有局域网 (172.16.0.0/12)' };
    if (a === 192 && b === 168) return { special: true, label: 'RFC 1918 私有局域网 (192.168.0.0/16)' };
    if (a === 127) return { special: true, label: '本机回环地址 (127.0.0.0/8)' };
    if (a === 100 && b >= 64 && b <= 127) return { special: true, label: 'RFC 6598 运营商级 NAT / CGNAT (100.64.0.0/10)' };
    if (a === 169 && b === 254) return { special: true, label: '链路本地地址 APIPA (169.254.0.0/16)' };
    if (a === 198 && (b === 18 || b === 19)) return { special: true, label: 'RFC 2544 基准测试 / 常见代理 Fake-IP 网段 (198.18.0.0/15)' };
    if (a === 192 && b === 0 && c === 2) return { special: true, label: 'RFC 5737 文档 / 测试网段 TEST-NET-1 (192.0.2.0/24)' };
    if (a === 198 && b === 51 && c === 100) return { special: true, label: 'RFC 5737 文档 / 测试网段 TEST-NET-2 (198.51.100.0/24)' };
    if (a === 203 && b === 0 && c === 113) return { special: true, label: 'RFC 5737 文档 / 测试网段 TEST-NET-3 (203.0.113.0/24)' };
    if (a === 192 && b === 88 && c === 99) return { special: true, label: 'RFC 7526 6to4 中继任播地址 (192.88.99.0/24)' };
    // 192.0.0.0/24 为 IETF 协议专用段；其中 .9 / .10 为全球可达的 PCP / TURN 任播地址，保留为公网
    if (a === 192 && b === 0 && c === 0 && parts[3] !== 9 && parts[3] !== 10) {
      return { special: true, label: 'RFC 6890 IETF 协议专用地址 (192.0.0.0/24)' };
    }
    if (a === 0 || a >= 224) return { special: true, label: '保留 / 组播 / 不可路由地址' };
    return { special: false, label: null };
  }
  if (isIPv6(ip)) {
    const h = parseIpv6Hextets(ip);
    if (!h) return { special: false, label: null };
    if (h.every((x) => x === 0)) return { special: true, label: 'IPv6 未指定地址 (::)' };
    if (h.slice(0, 7).every((x) => x === 0) && h[7] === 1) return { special: true, label: 'IPv6 回环地址 (::1)' };
    if ((h[0] & 0xffc0) === 0xfe80) return { special: true, label: 'IPv6 链路本地地址 (fe80::/10)' };
    if ((h[0] & 0xfe00) === 0xfc00) return { special: true, label: 'IPv6 唯一本地私有地址 ULA (fc00::/7)' };
    if ((h[0] & 0xff00) === 0xff00) return { special: true, label: 'IPv6 组播地址 (ff00::/8)' };
    if (h[0] === 0x2001 && h[1] === 0x0db8) return { special: true, label: 'RFC 3849 IPv6 文档地址段 (2001:db8::/32)' };
    if (h[0] === 0x3fff && (h[1] & 0xf000) === 0) return { special: true, label: 'RFC 9637 IPv6 文档地址段 (3fff::/20)' };
    if (h[0] === 0x2001 && (h[1] & 0xfff0) === 0x0010) return { special: true, label: 'RFC 7346 ORCHIDv2 地址段 (2001:10::/28)' };
    if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return { special: true, label: 'RFC 6666 IPv6 丢弃前缀 (100::/64)' };
    return { special: false, label: null };
  }
  return { special: false, label: null };
}

function normalizeAsn(raw) {
  if (!raw) return null;
  const m = String(raw).match(/AS\d+/i);
  if (m) return m[0].toUpperCase();
  if (/^\d+$/.test(String(raw).trim())) return `AS${String(raw).trim()}`;
  return null;
}

function detectKnownVendor(text, asn) {
  if (asn && COMMERCIAL_VPN_ASNS[asn]) return COMMERCIAL_VPN_ASNS[asn];
  for (const vendor of KNOWN_CLOUD_PROVIDERS) {
    if (vendor.pattern.test(text)) return vendor.name;
    if (asn && vendor.asns.includes(asn)) return vendor.name;
  }
  return null;
}

/**
 * 5+ Database GeoIP Cross-Verification & Geo-Drift Detector
 */
function buildGeoConsensus({ ipApi, ipSb, geoJs, ipQuery, freeIp, ipLoc, proxyCheck, ipWho, ipInfo }) {
  const entries = [];
  if (ipApi?.countryCode) {
    entries.push({
      source: 'IP-API',
      countryCode: ipApi.countryCode.toUpperCase(),
      country: ipApi.country || ipApi.countryCode,
      city: ipApi.city || '-',
    });
  }
  if (ipSb?.country_code) {
    entries.push({
      source: 'IP.SB',
      countryCode: ipSb.country_code.toUpperCase(),
      country: ipSb.country || ipSb.country_code,
      city: ipSb.city || '-',
    });
  }
  if (geoJs?.country_code) {
    entries.push({
      source: 'GeoJS',
      countryCode: geoJs.country_code.toUpperCase(),
      country: geoJs.country || geoJs.country_code,
      city: geoJs.city || '-',
    });
  }
  if (ipQuery?.location?.country_code) {
    entries.push({
      source: 'IPQuery',
      countryCode: ipQuery.location.country_code.toUpperCase(),
      country: ipQuery.location.country || ipQuery.location.country_code,
      city: ipQuery.location.city || '-',
    });
  }
  if (freeIp?.countryCode) {
    entries.push({
      source: 'FreeIPAPI',
      countryCode: freeIp.countryCode.toUpperCase(),
      country: freeIp.countryName || freeIp.countryCode,
      city: freeIp.cityName || '-',
    });
  }
  if (ipLoc?.country_code2) {
    entries.push({
      source: 'IPLocation',
      countryCode: ipLoc.country_code2.toUpperCase(),
      country: ipLoc.country_name || ipLoc.country_code2,
      city: '-',
    });
  }
  if (proxyCheck?.isocode) {
    entries.push({
      source: 'ProxyCheck.io',
      countryCode: proxyCheck.isocode.toUpperCase(),
      country: proxyCheck.country || proxyCheck.isocode,
      city: proxyCheck.city || '-',
    });
  }
  if (entries.length < 5 && ipWho?.country_code) {
    entries.push({
      source: 'IPWho.is',
      countryCode: ipWho.country_code.toUpperCase(),
      country: ipWho.country || ipWho.country_code,
      city: ipWho.city || '-',
    });
  }
  if (entries.length < 5 && ipInfo?.country) {
    entries.push({
      source: 'IPinfo.io',
      countryCode: String(ipInfo.country).toUpperCase(),
      country: String(ipInfo.country).toUpperCase(),
      city: ipInfo.city || '-',
    });
  }

  const counts = new Map();
  for (const e of entries) {
    if (!e.countryCode) continue;
    counts.set(e.countryCode, (counts.get(e.countryCode) || 0) + 1);
  }

  let consensusCode = null;
  let maxVotes = 0;
  let totalCoded = 0;
  for (const [code, count] of counts.entries()) {
    totalCoded += count;
    if (count > maxVotes) {
      maxVotes = count;
      consensusCode = code;
    }
  }

  const distinctCountries = [...counts.keys()];
  const agreementPct = totalCoded > 0 ? Math.round((maxVotes / totalCoded) * 100) : 100;
  const hasDrift = distinctCountries.length > 1;

  return {
    consensusCode,
    agreementPct,
    hasDrift,
    distinctCountries,
    totalSources: entries.length,
    entries: entries.slice(0, 6),
    summary: hasDrift
      ? `GeoIP drift (${distinctCountries.join(' vs ')}, ${agreementPct}%)`
      : `${totalCoded} GeoIP DBs agree (${consensusCode || '-'} · 100%)`,
  };
}

function parsePrefixLen(prefixStr) {
  if (!prefixStr) return null;
  const m = String(prefixStr).match(/\/(\d{1,3})\b/);
  return m ? Number(m[1]) : null;
}

export function classifyIpType({
  ip = '',
  ipApi,
  ipWho,
  ipInfo,
  ipSb,
  geoJs,
  ipQuery,
  peeringDb,
  asnTopology = null,
  proxyCheck,
  shodan,
  rdap,
  dnsbl,
  feedsRes,
  ptr,
  orgText,
  asn,
}) {
  const signals = [];
  const ipLower = String(ip || '').trim().toLowerCase();
  const shodanPorts = Array.isArray(shodan?.ports) ? shodan.ports : [];
  const shodanTags = (shodan?.tags || []).map((t) => String(t).toLowerCase());
  const shodanHostnames = Array.isArray(shodan?.hostnames) ? shodan.hostnames.join(' ') : '';
  const rdapDescrText = `${(rdap?.descr || []).join(' ')} ${(rdap?.remarks || []).join(' ')}`;
  const peeringType = String(peeringDb?.infoType || '').trim();
  const peeringName = String(peeringDb?.name || '').trim();
  const topoProfile = asnTopology?.profile || null;
  const topoProxyUpstreams = (asnTopology?.upstreamAsns || []).filter((u) => PROXY_HEAVY_UPSTREAM_ASNS.has(u));

  // Separate operator/ASN identity text from surface/self-reported PTR text so spoofed residential PTRs cannot override provider type
  const operatorText = `${orgText || ''} ${ipApi?.as || ''} ${ipApi?.asname || ''} ${ipInfo?.org || ''} ${ipSb?.organization || ''} ${ipSb?.asn_organization || ''} ${geoJs?.organization_name || ''} ${ipQuery?.isp?.org || ''} ${ipQuery?.isp?.isp || ''} ${peeringName} ${rdap?.org || ''} ${rdap?.netname || ''} ${rdapDescrText}`.toLowerCase();
  const text = `${operatorText} ${ptr || ''} ${proxyCheck?.provider || ''} ${proxyCheck?.organisation || ''} ${proxyCheck?.type || ''}`.toLowerCase();
  const pcType = String(proxyCheck?.type || '').toLowerCase();

  const ipcatDcHit = Boolean(feedsRes?.ipcatDc?.listed);
  const ipcatVendor = feedsRes?.ipcatDc?.vendor || null;
  const officialCloudHit = Boolean(feedsRes?.officialCloud?.listed);
  const officialCloudProvider = feedsRes?.officialCloud?.provider || null;
  const officialCloudRegion = feedsRes?.officialCloud?.region || null;
  const verifiedCrawlerHit = Boolean(feedsRes?.verifiedCrawler?.listed);
  const verifiedCrawlerBot = feedsRes?.verifiedCrawler?.bot || null;
  const officialInfraList = Array.isArray(feedsRes?.officialWhitelistInfra) ? feedsRes.officialWhitelistInfra : [];
  const officialCdnMatch = officialInfraList.find((m) => m.category === 'cdn') || null;
  const officialPlatformMatch =
    officialInfraList.find((m) => m.category === 'platform') ||
    officialInfraList.find((m) => m.category === 'monitoring') ||
    null;

  const knownPublicDns = KNOWN_PUBLIC_DNS_MAP[ipLower] || null;
  let vendor =
    knownPublicDns?.vendor ||
    verifiedCrawlerBot ||
    officialCdnMatch?.name ||
    officialPlatformMatch?.name ||
    (asn && PLATFORM_ASNS[asn]) ||
    (asn && CDN_ASNS[asn]) ||
    (asn && TRANSIT_WHOLESALE_ASNS[asn]) ||
    officialCloudProvider ||
    detectKnownVendor(operatorText, asn) ||
    ipcatVendor;

  const isStarlink = asn === 'AS14593' || /\bstarlink\b/i.test(operatorText);
  const isIcloudRelay = /\b(icloud.*relay|mask\.icloud|mask-h2\.icloud|icloud-content)\b/i.test(text);
  const isWarp =
    ipLower.startsWith('104.28.') ||
    /^2a09:bac[0-7]:/i.test(ipLower) ||
    /\bcloudflare\s*warp\b/i.test(text);
  const isGoogleFiber = asn === 'AS16591' || /\bgoogle\s*fiber\b/i.test(operatorText);

  if (isWarp) vendor = 'Cloudflare WARP';
  else if (isIcloudRelay) vendor = 'Apple iCloud Private Relay';

  const hasDnsPort = shodanPorts.includes(53) || shodanPorts.includes(853);
  const isHeuristicPublicDns =
    !knownPublicDns &&
    (PUBLIC_DNS_PTR_RE.test(ptr || '') || PUBLIC_DNS_TEXT_RE.test(`${text} ${ptr || ''}`)) &&
    (hasDnsPort || /\b(dns|resolver|root-servers)\b/i.test(`${orgText || ''} ${ptr || ''}`));
  const isPublicDns = Boolean(knownPublicDns || isHeuristicPublicDns);
  const isVerifiedCrawler = !isPublicDns && verifiedCrawlerHit;

  const x4bnetDcHit = Boolean(feedsRes?.x4bnetDc?.listed);
  const ipQueryDc = Boolean(ipQuery?.risk?.is_datacenter);
  const isVpsOrCloudAsn = Boolean(asn && (COMMERCIAL_VPN_ASNS[asn] || ULTRA_PROXY_VPS_ASNS.has(asn) || HIGH_TUNNEL_VPS_ASNS.has(asn)));
  const hasGenericVpsPtrEarly = GENERIC_VPS_PTR_RE.test(ptr || '');

  // Never trust Shodan's `cdn` tag alone on a VPS/Cloud host — VLESS-Reality / SNI-spoofing proxies on VPS often steal CDN TLS certs and get tagged `cloud + cdn`
  const isCdnFlag =
    !isPublicDns &&
    !isVerifiedCrawler &&
    !isIcloudRelay &&
    !isWarp &&
    !isVpsOrCloudAsn &&
    !hasGenericVpsPtrEarly &&
    (Boolean(officialCdnMatch) ||
      Boolean(asn && CDN_ASNS[asn]) ||
      (shodanTags.includes('cdn') && !shodanTags.includes('cloud')) ||
      CDN_PTR_RE.test(ptr || ''));

  const isAnycastFlag =
    !isPublicDns &&
    !isVerifiedCrawler &&
    !isCdnFlag &&
    (Boolean(ipInfo?.anycast) ||
      (Boolean(asn && ANYCAST_ASNS.has(asn)) && /\b(anycast|root-servers|backbone|edge)\b/i.test(text)));

  const isPlatformFlag =
    !isPublicDns &&
    !isVerifiedCrawler &&
    !isCdnFlag &&
    !isIcloudRelay &&
    !isGoogleFiber &&
    (Boolean(officialPlatformMatch) ||
      (Boolean(asn && PLATFORM_ASNS[asn]) &&
        !/\b(google cloud|gcp|cloud)\b/i.test(`${orgText || ''} ${ipApi?.asname || ''}`)));

  const isEducation =
    peeringType === 'Educational/Research' ||
    EDUCATION_KEYWORDS.some((kw) => operatorText.includes(kw)) ||
    /\.(edu|ac\.[a-z]{2}|edu\.[a-z]{2})$/i.test(ptr || '');

  const hasIdcMarker = /\bidc\b/i.test(operatorText);
  const hasIpBrokerMarker = IP_BROKER_LEASE_RE.test(`${operatorText} ${rdap?.status || ''}`);

  // Authoritative check: is the ACTUAL service provider a verified consumer residential broadband ISP?
  const asnVerifiedResidential = Boolean(asn && VERIFIED_RESIDENTIAL_ISP_ASNS.has(asn));
  const peeringVerifiedResidential = peeringType === 'Cable/DSL/ISP';
  const operatorBroadbandKeyword = RESIDENTIAL_KEYWORDS.some((kw) => operatorText.includes(kw));

  // Unknown-ASN BGP topology forensic signals (RIPEstat announced-prefixes + asn-neighbours)
  const topoSuspiciousHosting = Boolean(
    !asnVerifiedResidential &&
      !peeringVerifiedResidential &&
      ((topoProfile === 'fragmented_stub' && topoProxyUpstreams.length > 0) ||
        (topoProfile === 'tiny_stub' && topoProxyUpstreams.length > 0))
  );
  const topoFragmentedOrTinyStub = Boolean(
    !asnVerifiedResidential &&
      !peeringVerifiedResidential &&
      (topoProfile === 'fragmented_stub' || topoProfile === 'tiny_stub')
  );

  const isKnownTransitAsn = Boolean(asn && TRANSIT_WHOLESALE_ASNS[asn]);
  const isHostingFlag =
    !isStarlink &&
    !isPublicDns &&
    !isVerifiedCrawler &&
    !isCdnFlag &&
    !isPlatformFlag &&
    !isGoogleFiber &&
    (isWarp ||
      isIcloudRelay ||
      x4bnetDcHit ||
      ipcatDcHit ||
      officialCloudHit ||
      topoSuspiciousHosting ||
      (ipQueryDc && !asnVerifiedResidential && !peeringVerifiedResidential && !isKnownTransitAsn) ||
      Boolean(ipApi?.hosting) ||
      hasIdcMarker ||
      hasIpBrokerMarker ||
      isVpsOrCloudAsn ||
      ['hosting', 'vpn', 'tor', 'compromised server', 'inference engine'].includes(pcType) ||
      shodanTags.some((t) => ['cloud', 'vpn', 'tor'].includes(t)) ||
      (peeringType === 'Content' && !asnVerifiedResidential && !peeringVerifiedResidential) ||
      (!isKnownTransitAsn && (DATACENTER_KEYWORDS.some((kw) => operatorText.includes(kw)) || HOSTING_ORG_EXTENDED_RE.test(operatorText))));

  const isTransitFlag =
    !isPublicDns &&
    !isCdnFlag &&
    !isPlatformFlag &&
    !isEducation &&
    !isHostingFlag &&
    !asnVerifiedResidential &&
    !peeringVerifiedResidential &&
    (Boolean(asn && TRANSIT_WHOLESALE_ASNS[asn]) || peeringType === 'NSP');

  const hasMobileKeyword = MOBILE_KEYWORDS.some((kw) => operatorText.includes(kw));
  const hasPublicServerPorts = shodanPorts.includes(80) || shodanPorts.includes(443) || shodanPorts.includes(25);
  // Guard against ip-api marking fixed-line IDC web servers (e.g. China Telecom IDC hosting baidu.com) as mobile
  const isMobile =
    !isHostingFlag &&
    !isTransitFlag &&
    !isPublicDns &&
    !isCdnFlag &&
    !isPlatformFlag &&
    (pcType === 'wireless' ||
      Boolean(ipQuery?.risk?.is_mobile) ||
      hasMobileKeyword ||
      (Boolean(ipApi?.mobile) && !hasPublicServerPorts));

  const isIspInfra =
    !isPublicDns &&
    !isCdnFlag &&
    !isPlatformFlag &&
    !isHostingFlag &&
    !isTransitFlag &&
    !isMobile &&
    !isEducation &&
    ISP_INFRA_PTR_RE.test(ptr || '');

  const spfblAttrHit = Boolean(
    dnsbl?.results?.some((r) => r.zone === 'dnsbl.spfbl.net' && r.status === 'attribute' && r.rawCodes?.includes('127.0.0.4'))
  );

  // Collect surface / self-reported residential claims (PTR, ProxyCheck, RDAP remarks)
  const residentialClaims = [];
  if (pcType === 'residential') residentialClaims.push('ProxyCheck: Residential');
  if (ptr && SELF_REPORTED_RES_PTR_RE.test(ptr)) residentialClaims.push(`Residential PTR (${ptr})`);
  if (SELF_REPORTED_RES_RDAP_RE.test(`${rdap?.netname || ''} ${rdapDescrText}`)) residentialClaims.push('RDAP/WHOIS residential label');

  // Unknown regional carrier verified via RIPEstat BGP topology (large IPv4 footprint + >=5 downstream ASNs + residential consumer indicator)
  const topoVerifiedMajorCarrier = Boolean(
    topoProfile === 'major_carrier' &&
      !isHostingFlag &&
      !isTransitFlag &&
      !isKnownTransitAsn &&
      (residentialClaims.length > 0 || spfblAttrHit || operatorBroadbandKeyword)
  );

  // Strict provider-authoritative consumer broadband check (PTR or ProxyCheck alone NEVER qualifies!)
  const isVerifiedResidentialProvider =
    !isHostingFlag &&
    !isTransitFlag &&
    !isPublicDns &&
    !isCdnFlag &&
    !isPlatformFlag &&
    !isEducation &&
    !topoFragmentedOrTinyStub &&
    (isStarlink ||
      isGoogleFiber ||
      asnVerifiedResidential ||
      peeringVerifiedResidential ||
      operatorBroadbandKeyword ||
      topoVerifiedMajorCarrier);

  const isEnterprisePeering = ['Enterprise', 'Government', 'Non-Profit'].includes(peeringType);
  const isBusinessHint =
    isEnterprisePeering ||
    pcType === 'business' ||
    /\b(corp|corporation|enterprise|llc|inc|ltd|gmbh|pte|b\.v\.|s\.a\.|bank|financial|insurance|government|ministry|office|solutions|technologies|systems|networks)\b/i.test(
      `${orgText || ''} ${rdap?.org || ''} ${peeringName}`
    );

  if (vendor) signals.push(`Vendor / Infra: ${vendor}`);
  if (peeringType) signals.push(`PeeringDB ASN Type: ${peeringType}${peeringName ? ` (${peeringName})` : ''}`);
  if (asnTopology) {
    signals.push(
      `RIPEstat BGP Topology: ${topoProfile} (${(asnTopology.v4TotalIps || 0).toLocaleString()} IPv4s, ${asnTopology.v4PrefixCount} prefixes, ${asnTopology.slash24Ratio}% /24, ${asnTopology.rightNeighbours} customer ASNs)`
    );
  }

  let code = 'business';
  let subType = 'commercial';
  let providerType = 'enterprise_business';
  let label = '商业 / 常规网络 (Business)';
  let usage = 'Commercial / Unverified ISP';
  let confidence = 75;

  if (isPublicDns) {
    code = 'public_dns';
    subType = knownPublicDns ? 'known_public_dns' : 'public_dns_heuristic';
    providerType = 'public_dns';
    label = '公共 DNS 解析器 (Public DNS / Anycast)';
    usage = knownPublicDns?.usage || 'Public DNS Resolver (UDP 53 / DoT / DoH)';
    confidence = knownPublicDns ? 99 : 94;
    if (knownPublicDns) signals.push(`Verified Public DNS Registry: ${knownPublicDns.vendor}`);
    if (ptr) signals.push(`DNS Resolver PTR: ${ptr}`);
    if (hasDnsPort) signals.push(`Shodan DNS ports: ${shodanPorts.filter((p) => p === 53 || p === 853).join(', ')}`);
    if (knownPublicDns?.anycast !== false) signals.push('Global / Regional BGP Anycast DNS');
  } else if (isVerifiedCrawler) {
    code = 'crawler';
    subType = 'verified_bot';
    providerType = 'verified_crawler';
    label = '官方搜索引擎 / AI 爬虫 (Verified Bot)';
    usage = `${verifiedCrawlerBot} Official Crawler`;
    vendor = verifiedCrawlerBot;
    confidence = 99;
    signals.push(`Verified Official Crawler Registry: ${verifiedCrawlerBot} (${feedsRes.verifiedCrawler.cidr})`);
    if (ptr) signals.push(`Crawler PTR: ${ptr}`);
  } else if (isCdnFlag) {
    code = 'cdn';
    subType = 'cdn_edge';
    providerType = 'cdn';
    label = 'CDN / 边缘加速节点 (CDN / Edge)';
    usage = 'Global Edge CDN / WAF / Reverse Proxy';
    confidence = asn && CDN_ASNS[asn] ? 96 : 90;
    if (asn && CDN_ASNS[asn]) signals.push(`Dedicated CDN ASN: ${asn} (${CDN_ASNS[asn]})`);
    if (shodanTags.includes('cdn')) signals.push('Shodan tag: cdn');
    if (CDN_PTR_RE.test(ptr || '')) signals.push(`CDN PTR: ${ptr}`);
    signals.push('Anycast Edge Delivery Network');
  } else if (isAnycastFlag) {
    code = 'anycast';
    subType = 'anycast_backbone';
    providerType = 'anycast';
    label = '全球任播基础设施 (Anycast)';
    usage = 'Global BGP Anycast Infrastructure';
    confidence = 95;
    signals.push('Global BGP Anycast infrastructure');
  } else if (isPlatformFlag) {
    code = 'platform';
    subType = 'first_party_platform';
    providerType = 'platform';
    label = '互联网平台 / 内容服务 (Platform / SaaS)';
    const platName = officialPlatformMatch?.name || (asn && PLATFORM_ASNS[asn]) || vendor || 'Platform';
    usage = `${platName} First-Party Infrastructure`;
    vendor = platName;
    confidence = officialPlatformMatch ? 98 : 95;
    if (officialPlatformMatch) signals.push(`Official Platform Whitelist: ${officialPlatformMatch.name} (${officialPlatformMatch.cidr})`);
    if (asn && PLATFORM_ASNS[asn]) signals.push(`First-party platform ASN: ${asn} (${PLATFORM_ASNS[asn]})`);
    if (ptr) signals.push(`Platform PTR: ${ptr}`);
  } else if (isEducation) {
    code = 'education';
    subType = 'academic';
    providerType = 'education';
    label = '教育科研网 (Education)';
    usage = 'University / Research';
    confidence = 88;
    signals.push('Education / Research ASN or PTR');
  } else if (isMobile) {
    code = 'mobile';
    subType = 'cellular';
    providerType = 'mobile_carrier';
    label = '移动蜂窝网络 (Mobile / 4G·5G)';
    usage = 'Cellular Carrier';
    confidence = 89;
    signals.push('Mobile cellular carrier indicator');
  } else if (isIspInfra) {
    code = 'isp_infra';
    subType = 'carrier_core';
    providerType = 'isp_infra';
    label = '运营商基础设施 (ISP Core / DNS / MX)';
    usage = 'Carrier Nameserver / Mail / Core Router';
    confidence = 90;
    signals.push(`Carrier infrastructure PTR: ${ptr}`);
    if (hasDnsPort) signals.push('Authoritative / Carrier DNS service');
  } else if (isHostingFlag) {
    code = 'datacenter';
    providerType = isWarp || isIcloudRelay || (asn && COMMERCIAL_VPN_ASNS[asn]) ? 'vpn_proxy_provider' : 'datacenter_hosting';
    if (isWarp || isIcloudRelay || (asn && COMMERCIAL_VPN_ASNS[asn])) {
      subType = 'vpn_hosting';
      label = '商业 VPN / 隐私中继机房 (VPN Hosting)';
      usage = 'Commercial VPN / Privacy Relay Infrastructure';
    } else if (hasIdcMarker) {
      subType = 'carrier_idc';
      label = '运营商 IDC 数据中心 (Carrier IDC)';
      usage = 'Carrier Datacenter / Server Hosting';
    } else if (hasIpBrokerMarker || topoSuspiciousHosting) {
      subType = 'leased_hosting';
      label = '租赁 / 托管机房段 (Leased Hosting / Broker)';
      usage = 'IP Broker / Leased Hosting Block';
    } else {
      subType = 'cloud_vps';
      label = '机房 / 云主机 (Datacenter / Cloud)';
      usage = officialCloudHit
        ? `${officialCloudProvider}${officialCloudRegion ? ` · Region ${officialCloudRegion}` : ''}`
        : 'Cloud / VPS / Hosting';
    }
    confidence =
      officialCloudHit
        ? 98
        : isWarp || isIcloudRelay || x4bnetDcHit || ipcatDcHit || ipQueryDc || ipApi?.hosting || hasIdcMarker || isVpsOrCloudAsn
          ? 95
          : 88;
    if (isWarp) signals.push('Cloudflare WARP egress IP range');
    if (isIcloudRelay) signals.push('Apple iCloud Private Relay marker');
    if (officialCloudHit) {
      signals.push(
        `Official Public Cloud Registry: ${officialCloudProvider}${officialCloudRegion ? ` (${officialCloudRegion})` : ''} [${feedsRes.officialCloud.cidr}]`
      );
    }
    if (x4bnetDcHit) signals.push(`Global Datacenter/VPN CIDR (${feedsRes.x4bnetDc.cidr})`);
    if (ipcatDcHit) signals.push(`IPcat Named Datacenter (${ipcatVendor}: ${feedsRes.ipcatDc.range})`);
    if (topoSuspiciousHosting) signals.push(`Unknown stub ASN routed via proxy-heavy upstream(s): ${topoProxyUpstreams.join(', ')}`);
    if (ipQueryDc) signals.push('IPQuery datacenter flag');
    if (ipApi?.hosting) signals.push('IP-API hosting flag');
    if (hasIdcMarker) signals.push(`IDC ASN/Org marker (${ipApi?.asname || asn || 'IDC'})`);
    if (hasIpBrokerMarker) signals.push('RDAP/WHOIS leased / IP-broker block indicator');
    if (['hosting', 'vpn', 'tor'].includes(pcType)) signals.push(`ProxyCheck: ${proxyCheck.type}`);
    if (shodanTags.includes('cloud')) signals.push('Shodan tag: cloud');
    if (shodanHostnames && hasPublicServerPorts) signals.push(`Active server hostnames on ports ${shodanPorts.slice(0, 4).join(',')}`);
    if (isVpsOrCloudAsn) signals.push(`Cloud / VPN ASN (${asn})`);
  } else if (isTransitFlag) {
    code = 'transit';
    subType = 'wholesale_nsp';
    providerType = 'transit_wholesale';
    label = '骨干转发 / 批发网络 (Transit / NSP)';
    usage = 'B2B Backbone Transit / Wholesale Network';
    confidence = asn && TRANSIT_WHOLESALE_ASNS[asn] ? 95 : 88;
    if (asn && TRANSIT_WHOLESALE_ASNS[asn]) signals.push(`B2B Transit/Wholesale ASN: ${asn} (${TRANSIT_WHOLESALE_ASNS[asn]})`);
    if (peeringType === 'NSP') signals.push('PeeringDB registered as NSP (non-residential network service provider)');
  } else if (isVerifiedResidentialProvider) {
    code = 'residential';
    subType = isStarlink ? 'satellite' : 'broadband';
    providerType = 'residential_isp';
    label = isStarlink ? '卫星住宅宽带 (Starlink Residential)' : '住宅家宽 (Residential ISP)';
    usage = isStarlink ? 'LEO Satellite Broadband' : 'Consumer Broadband';
    confidence = asnVerifiedResidential || peeringVerifiedResidential || isStarlink || isGoogleFiber ? 94 : 86;
    if (asnVerifiedResidential) signals.push(`Verified consumer broadband ASN (${asn})`);
    if (peeringVerifiedResidential) signals.push('PeeringDB verified Cable/DSL/ISP');
    if (pcType === 'residential') signals.push('ProxyCheck: Residential');
    if (!ipApi?.hosting && !ipApi?.proxy) signals.push('No hosting/proxy markers');
    if (operatorBroadbandKeyword) signals.push('Consumer broadband carrier');
    if (ptr && SELF_REPORTED_RES_PTR_RE.test(ptr)) signals.push('Residential PTR pattern');
    if (spfblAttrHit) signals.push('SPFBL 127.0.0.4: Non-mail / residential / dynamic NAT attribute');
  } else {
    // Provider-authoritative fallback: NEVER default an unverified non-broadband operator to consumer residential!
    code = 'business';
    subType = isEnterprisePeering ? 'enterprise' : 'commercial';
    providerType = 'enterprise_business';
    label = isBusinessHint ? '商业 / 企业专线 (Business)' : '商业 / 常规网络 (Commercial / Unverified ISP)';
    usage = isBusinessHint ? 'Enterprise / Commercial Network' : 'Unverified Non-Residential Operator';
    confidence = isEnterprisePeering ? 88 : isBusinessHint ? 80 : 72;
    signals.push(
      isEnterprisePeering
        ? `PeeringDB registered as ${peeringType}`
        : 'Operator is not a verified consumer residential broadband ISP'
    );
  }

  // Detect Fake Residential / Self-Reported Residential Mismatch (自报家宽但实际服务商并非家宽运营商)
  const residentialSpoofed = Boolean(
    residentialClaims.length > 0 &&
      !isVerifiedResidentialProvider &&
      code !== 'residential' &&
      code !== 'mobile' &&
      code !== 'isp_infra' &&
      !isPublicDns &&
      !isVerifiedCrawler &&
      !isCdnFlag &&
      !isPlatformFlag &&
      !isEducation
  );
  const residentialSpoofReason = residentialSpoofed
    ? `Self-reported residential (${residentialClaims.join(', ')}) overridden by actual provider type: ${label}`
    : null;
  if (residentialSpoofed) {
    signals.unshift(`Provider-Type Override (Fake Residential): ${residentialClaims.join(' + ')} ≠ ${label}`);
  }

  // Dual-ISP vs Single-ISP vs Pure IDC Structure Analysis
  const asnLayerText = `${ipApi?.asname || ''} ${ipApi?.as || ''} ${ipInfo?.org || ''} ${ipSb?.asn_organization || ''} ${geoJs?.organization_name || ''} ${ipQuery?.isp?.org || ''} ${peeringName}`.toLowerCase();
  const orgLayerText = `${rdap?.org || ''} ${rdap?.netname || ''} ${rdapDescrText} ${proxyCheck?.organisation || ''} ${ipApi?.org || ''}`.toLowerCase();

  const asnIsHosting =
    isWarp ||
    isIcloudRelay ||
    x4bnetDcHit ||
    ipcatDcHit ||
    officialCloudHit ||
    topoSuspiciousHosting ||
    isTransitFlag ||
    peeringType === 'Content' ||
    peeringType === 'NSP' ||
    DATACENTER_KEYWORDS.some((kw) => asnLayerText.includes(kw)) ||
    HOSTING_ORG_EXTENDED_RE.test(asnLayerText) ||
    /\bidc\b/i.test(asnLayerText) ||
    Boolean(ipApi?.hosting) ||
    isVpsOrCloudAsn;
  const orgIsHosting =
    DATACENTER_KEYWORDS.some((kw) => orgLayerText.includes(kw)) ||
    HOSTING_ORG_EXTENDED_RE.test(orgLayerText) ||
    /\bidc\b/i.test(orgLayerText) ||
    hasIpBrokerMarker;
  const asnIsIsp = asnVerifiedResidential || peeringVerifiedResidential || RESIDENTIAL_KEYWORDS.some((kw) => asnLayerText.includes(kw)) || MOBILE_KEYWORDS.some((kw) => asnLayerText.includes(kw));
  const orgIsIsp = RESIDENTIAL_KEYWORDS.some((kw) => orgLayerText.includes(kw)) || MOBILE_KEYWORDS.some((kw) => orgLayerText.includes(kw));

  let ispStructure = {
    code: 'single_isp',
    label: '单 ISP / 混合商业网络',
    asnLayer: asnIsHosting ? 'IDC / Hosting ASN' : 'Business / Unverified ASN',
    orgLayer: orgIsHosting ? 'Hosting / Leased Org' : 'Commercial Allocation',
    detail: 'Hybrid ISP / Commercial block',
  };

  if (code === 'public_dns') {
    ispStructure = {
      code: 'public_dns_infra',
      label: '公共 DNS 基础设施 (Public DNS)',
      asnLayer: knownPublicDns?.anycast === false ? 'Carrier DNS ASN' : 'Global Anycast DNS ASN',
      orgLayer: vendor || 'Public DNS Resolver',
      detail: 'Public DNS Resolver Infrastructure',
    };
  } else if (code === 'crawler') {
    ispStructure = {
      code: 'verified_crawler',
      label: '官方验证爬虫基础设施 (Verified Crawler)',
      asnLayer: 'Official Search / AI Platform ASN',
      orgLayer: vendor || 'Verified Bot',
      detail: 'Matched official published search/AI crawler prefix list',
    };
  } else if (code === 'cdn') {
    ispStructure = {
      code: 'cdn_edge',
      label: 'CDN 边缘加速架构 (Anycast CDN)',
      asnLayer: 'Anycast Edge ASN',
      orgLayer: vendor || 'Edge Delivery Network',
      detail: 'Global CDN / Reverse Proxy Edge',
    };
  } else if (code === 'anycast') {
    ispStructure = {
      code: 'anycast_infra',
      label: '全球任播基础设施 (Anycast)',
      asnLayer: 'Anycast Backbone ASN',
      orgLayer: 'Public Edge Infra',
      detail: 'Global Anycast Infrastructure',
    };
  } else if (code === 'platform') {
    ispStructure = {
      code: 'platform_infra',
      label: '大型互联网自有基础设施 (First-Party)',
      asnLayer: `${vendor || 'Platform'} Backbone ASN`,
      orgLayer: 'First-Party Service Network',
      detail: 'Dedicated first-party Internet platform network',
    };
  } else if (code === 'isp_infra') {
    ispStructure = {
      code: 'isp_core',
      label: '运营商核心基础设施 (ISP Infra)',
      asnLayer: 'Carrier Backbone ASN',
      orgLayer: 'Carrier DNS / MX / Core Node',
      detail: 'ISP infrastructure host (non-consumer endpoint)',
    };
  } else if (code === 'transit') {
    ispStructure = {
      code: 'transit_nsp',
      label: '骨干转发 / 批发网络 (Transit / NSP)',
      asnLayer: 'Tier-1/2 Transit NSP ASN',
      orgLayer: orgIsHosting ? 'Leased / Hosting Block' : 'Wholesale Network Block',
      detail: 'Non-residential carrier transit / wholesale network',
    };
  } else if (code === 'mobile') {
    ispStructure = {
      code: 'mobile_isp',
      label: '移动蜂窝双 ISP (Cellular)',
      asnLayer: 'Mobile Carrier ASN',
      orgLayer: 'Cellular Pool',
      detail: 'Mobile carrier direct pool',
    };
  } else if (code === 'residential' && !asnIsHosting && !orgIsHosting && (asnIsIsp || orgIsIsp)) {
    ispStructure = {
      code: 'dual_isp',
      label: '双 ISP（高信任原生家宽属性）',
      asnLayer: 'Consumer Broadband ASN',
      orgLayer: 'Carrier Direct Allocation',
      detail: 'Both ASN and WHOIS block belong to verified consumer ISP',
    };
  } else if (asnIsHosting && orgIsHosting) {
    ispStructure = {
      code: 'pure_idc',
      label: '纯机房 IDC（双托管属性）',
      asnLayer: 'Cloud / IDC ASN',
      orgLayer: 'Datacenter / VPS Block',
      detail: 'Both ASN and block belong to hosting/cloud',
    };
  } else if (asnIsHosting !== orgIsHosting || residentialSpoofed) {
    ispStructure = {
      code: 'single_isp',
      label: residentialSpoofed ? '单 ISP / 伪家宽租用段 (Mismatch)' : '单 ISP / 商业租用段 (Hybrid)',
      asnLayer: asnIsHosting ? 'Hosting / Transit ASN' : 'Business / ISP ASN',
      orgLayer: orgIsHosting ? 'Hosting / Leased Org' : 'Reassigned / Commercial Org',
      detail: residentialSpoofed
        ? 'Self-reported residential label conflicts with actual hosting/non-broadband ASN'
        : 'ASN layer differs from block org layer',
    };
  }

  return {
    code,
    subType,
    providerType,
    peeringDbType: peeringType || null,
    label,
    usage,
    confidence,
    vendor,
    cloudRegion: officialCloudRegion || null,
    residentialSpoofed,
    residentialSpoofReason,
    residentialClaims,
    isIcloudRelay,
    isWarp,
    isPublicDns: code === 'public_dns',
    isCrawler: code === 'crawler',
    isCdn: code === 'cdn',
    isPlatform: code === 'platform',
    isIspInfra: code === 'isp_infra',
    isTransit: code === 'transit',
    isDatacenter: code === 'datacenter',
    isResidential: code === 'residential',
    isMobile: code === 'mobile',
    isAnycast: code === 'anycast' || code === 'cdn' || (code === 'public_dns' && knownPublicDns?.anycast !== false),
    ispStructure,
    signals: [...new Set(signals)],
  };
}

/**
 * Strict 5-Layer VPN / Proxy / Tor / Residential Proxy / Stealth VPS Tunnel Evaluator.
 * Exported as a pure function for deterministic automated testing.
 */
export function evaluateAnonymity({
  ip = '',
  asn = null,
  org = '',
  ptr = null,
  prefix = null,
  rdap = null,
  asnTopology = null,
  fcrdnsVerified = false,
  ipType = {},
  nativeCheck = {},
  geoConsensus = {},
  ipApi = null,
  ipQuery = null,
  freeIp = null,
  proxyCheck = null,
  ipqs = null,
  dnsblRes = { results: [] },
  feedsRes = {},
  openPorts = [],
  shodanTags = [],
  shodanHostnames = [],
}) {
  const ipLower = String(ip || '').trim().toLowerCase();
  const hostnameList = (Array.isArray(shodanHostnames) ? shodanHostnames : [])
    .map((h) => String(h || '').trim().toLowerCase())
    .filter(Boolean);
  const pcProxyYes = String(proxyCheck?.proxy || '').toLowerCase() === 'yes';
  const pcTypeLower = String(proxyCheck?.type || '').toLowerCase();
  const ptrLower = String(ptr || '').toLowerCase();
  const orgLower = String(org || '').toLowerCase();
  const isInfraExempt = Boolean(
    ipType.isPublicDns ||
      ipType.isCrawler ||
      ipType.isCdn ||
      ipType.isPlatform ||
      ipType.isIspInfra ||
      ipType.isAnycast ||
      KNOWN_PUBLIC_DNS_MAP[ipLower]
  );

  const dnsblList = Array.isArray(dnsblRes?.results) ? dnsblRes.results : [];
  const torDnsblHit = dnsblList.some((r) => r.listed && r.category === 'tor');
  const proxyDnsblHit = dnsblList.some(
    (r) => r.listed && (r.category === 'proxy' || r.codeDetails?.some((d) => d.proxyHint))
  );

  const commercialVpnAsnName = asn ? COMMERCIAL_VPN_ASNS[asn] || null : null;
  const isUltraProxyVpsAsn = Boolean(asn && ULTRA_PROXY_VPS_ASNS.has(asn));
  const isHighTunnelVpsAsn = Boolean(asn && HIGH_TUNNEL_VPS_ASNS.has(asn));

  const x4bnetHit = Boolean(feedsRes?.x4bnetVpn?.listed);
  const x4bnetDcHit = Boolean(feedsRes?.x4bnetDc?.listed);
  const ipcatDcHit = Boolean(feedsRes?.ipcatDc?.listed);
  const officialCloudHit = Boolean(feedsRes?.officialCloud?.listed);
  const mullvadHit = Boolean(feedsRes?.mullvadVpn?.listed);
  const nordVpnHit = Boolean(feedsRes?.nordVpn?.listed);
  const ivpnHit = Boolean(feedsRes?.ivpn?.listed);
  const riseupVpnHit = Boolean(feedsRes?.riseupVpn?.listed);
  const tailscaleDerpHit = Boolean(feedsRes?.tailscaleDerp?.listed);
  const openProxyHit = Boolean(feedsRes?.openProxy?.listed);
  const freeIpProxyHit = Boolean(freeIp?.isProxy);
  const ipQueryVpn = !isInfraExempt && Boolean(ipQuery?.risk?.is_vpn);
  const ipQueryProxy = !isInfraExempt && Boolean(ipQuery?.risk?.is_proxy);
  const ipQueryTor = Boolean(ipQuery?.risk?.is_tor);
  const ipQueryRiskScore = typeof ipQuery?.risk?.risk_score === 'number' ? ipQuery.risk.risk_score : null;

  const subnet = feedsRes?.subnetContamination || {};
  const vpnNeighbors = Number(subnet.vpnNeighbors) || 0;
  const proxyNeighbors = Number(subnet.proxyNeighbors) || 0;
  const pollutedNeighbors = Number(subnet.pollutedNeighbors) || 0;

  const hasOpenProxyPorts = !isInfraExempt && openPorts.some((p) => p.proxy);
  const hasVpnPorts = !isInfraExempt && openPorts.some((p) => p.vpn);
  const hasTunnelPorts = !isInfraExempt && openPorts.some((p) => p.tunnel);
  const hasStealthHighPort =
    !isInfraExempt &&
    !openPorts.some((p) => p.port === 80) &&
    openPorts.some((p) => p.port >= 10000 && !p.proxy && !p.vpn && !p.tunnel && p.port !== 27017);

  const ptrVpnHint = !isInfraExempt && VPN_PTR_KEYWORDS.some((kw) => ptrLower.includes(kw));
  const orgVpnHint =
    !isInfraExempt &&
    /\b(vpn|mullvad|nordvpn|expressvpn|protonvpn|surfshark|wireguard|openvpn|ivpn|airvpn|purevpn|vyprvpn|hidemyass|tunnelbear|privateinternetaccess|zscaler|netskope|bright\s*data|luminati|oxylabs|smartproxy)\b/i.test(
      `${ptrLower} ${orgLower}`
    );

  const isWarp = Boolean(ipType.isWarp) || ipLower.startsWith('104.28.') || /^2a09:bac[0-7]:/i.test(ipLower);
  const isIcloudRelay = Boolean(ipType.isIcloudRelay);
  const vpnSubnetConfirmed = !isInfraExempt && vpnNeighbors >= 2;

  const torRelayHit = Boolean(feedsRes?.torRelayListed);
  const isTor =
    Boolean(feedsRes?.torExitListed) ||
    torRelayHit ||
    torDnsblHit ||
    ipQueryTor ||
    pcTypeLower === 'tor' ||
    shodanTags.includes('tor') ||
    Boolean(ipqs?.tor) ||
    openPorts.some((p) => p.tor);

  const isVpn =
    mullvadHit ||
    nordVpnHit ||
    ivpnHit ||
    riseupVpnHit ||
    tailscaleDerpHit ||
    x4bnetHit ||
    ipQueryVpn ||
    Boolean(commercialVpnAsnName) ||
    vpnSubnetConfirmed ||
    isWarp ||
    isIcloudRelay ||
    pcTypeLower === 'vpn' ||
    shodanTags.includes('vpn') ||
    Boolean(ipqs?.vpn) ||
    Boolean(proxyCheck?.operator?.name) ||
    hasVpnPorts ||
    orgVpnHint;

  const pcExplicitProxy = pcProxyYes && !isTor && !isVpn;
  const pcRisk = typeof proxyCheck?.risk === 'number' ? proxyCheck.risk : null;
  const ipApiProxyRaw = Boolean(ipApi?.proxy) && !isInfraExempt;
  const resProxyFarmConfirmed = Boolean((ipType.isResidential || ipType.isMobile) && proxyNeighbors >= 3);

  // Single-Weak-Signal Guard: on a verified consumer residential/mobile ISP, an isolated ipApi.proxy=true
  // with ZERO corroboration from all 17 feeds, 15 DNSBLs, IPQuery, ProxyCheck, Shodan, or /24 neighbors
  // is downgraded to suspected (moderate risk) rather than blindly condemned as a confirmed proxy.
  const corroboratingProxyCount = [
    openProxyHit,
    ipQueryProxy,
    ipQueryVpn,
    pcExplicitProxy,
    freeIpProxyHit,
    proxyDnsblHit,
    shodanTags.includes('proxy'),
    Boolean(ipqs?.proxy),
    hasOpenProxyPorts,
    proxyNeighbors >= 1,
    vpnNeighbors >= 1,
    ptrVpnHint,
    pcRisk !== null && pcRisk >= 50,
    ipQueryRiskScore !== null && ipQueryRiskScore >= 50,
  ].filter(Boolean).length;

  const isCleanVerifiedConsumerIsp = Boolean(
    (ipType.isResidential || ipType.isMobile) && !ipType.residentialSpoofed && !ipType.isDatacenter
  );
  const singleWeakSignalGuard = Boolean(
    ipApiProxyRaw && !isTor && !isVpn && isCleanVerifiedConsumerIsp && corroboratingProxyCount === 0
  );
  const ipApiProxyTrusted = ipApiProxyRaw && !singleWeakSignalGuard;

  const baseIsProxy =
    openProxyHit ||
    ipQueryProxy ||
    pcExplicitProxy ||
    freeIpProxyHit ||
    (ipApiProxyTrusted && !isTor && !isVpn) ||
    proxyDnsblHit ||
    shodanTags.includes('proxy') ||
    Boolean(ipqs?.proxy) ||
    hasOpenProxyPorts ||
    resProxyFarmConfirmed;

  // Strict Unlisted-IP Behavioral, Structural (BGP/Topology/RDAP/Broker), & Fake-Residential Heuristic Engine
  const has443OnlyNo80 = openPorts.some((p) => p.port === 443) && !openPorts.some((p) => p.port === 80);
  const hasStandardWeb = openPorts.some((p) => p.port === 80) && openPorts.some((p) => p.port === 443);
  const hasSelfSignedTag = shodanTags.includes('self-signed');
  const hasGenericVpsPtr = GENERIC_VPS_PTR_RE.test(ptr || '');
  const bgpPrefixLen = parsePrefixLen(prefix);
  const rdapBlob = `${rdap?.status || ''} ${rdap?.netname || ''} ${rdap?.org || ''} ${(rdap?.descr || []).join(' ')} ${(rdap?.remarks || []).join(' ')}`;
  const hasBrokerOrLeasedRdap = IP_BROKER_LEASE_RE.test(rdapBlob);

  const topoProfile = asnTopology?.profile || null;
  const topoProxyUpstreams = (asnTopology?.upstreamAsns || []).filter((u) => PROXY_HEAVY_UPSTREAM_ASNS.has(u));
  const topoIsStub = Boolean(asnTopology && asnTopology.rightNeighbours === 0);
  const topoIsSuspiciousStub = Boolean(
    topoProfile === 'fragmented_stub' ||
      (topoProfile === 'tiny_stub' && !ipType.isResidential) ||
      (topoIsStub && topoProxyUpstreams.length > 0)
  );

  const isDatacenterCandidate = Boolean(
    isUltraProxyVpsAsn ||
      isHighTunnelVpsAsn ||
      ipType.isDatacenter ||
      ipType.isTransit ||
      ipType.residentialSpoofed ||
      x4bnetDcHit ||
      ipcatDcHit ||
      officialCloudHit ||
      topoIsSuspiciousStub
  );

  let tunnelScore = 0;
  const tunnelReasons = [];

  if (!isTor && !isVpn && !baseIsProxy && !isInfraExempt) {
    if (singleWeakSignalGuard) {
      tunnelScore += 42;
      tunnelReasons.push('IP-API proxy flag (single uncorroborated signal on verified residential ISP — downgraded to suspected)');
    } else if (isDatacenterCandidate) {
      if (isUltraProxyVpsAsn) {
        tunnelScore += 36;
        tunnelReasons.push(`Ultra-high proxy/airport VPS ASN (${asn})`);
      } else if (isHighTunnelVpsAsn) {
        tunnelScore += 26;
        tunnelReasons.push(`High-tunnel cloud/VPS ASN (${asn})`);
      } else if (ipType.isTransit) {
        tunnelScore += 24;
        tunnelReasons.push(`B2B Transit / Wholesale NSP network (${asn || 'NSP'})`);
      } else if (ipType.ispStructure?.code === 'pure_idc' || ipType.isDatacenter) {
        tunnelScore += 12;
        tunnelReasons.push('Pure datacenter / IDC allocation');
      }

      if (x4bnetDcHit && !ipApi?.hosting) {
        tunnelScore += 18;
        tunnelReasons.push(`Unlisted stealth hosting hit Global Datacenter/VPN CIDR (${feedsRes.x4bnetDc.cidr})`);
      }
      if (ipcatDcHit && !ipApi?.hosting && !x4bnetDcHit) {
        tunnelScore += 18;
        tunnelReasons.push(`Unlisted stealth hosting hit IPcat Datacenter (${feedsRes.ipcatDc.vendor})`);
      }
      if (officialCloudHit && !ipApi?.hosting && !x4bnetDcHit && !ipcatDcHit) {
        tunnelScore += 18;
        tunnelReasons.push(`Unlisted cloud host hit Official ${feedsRes.officialCloud.provider} Registry (${feedsRes.officialCloud.cidr})`);
      }
      if (topoProfile === 'fragmented_stub') {
        tunnelScore += 22;
        tunnelReasons.push(
          `Unknown fragmented stub ASN (${asnTopology.slash24Ratio}% /24 blocks across ${asnTopology.v4PrefixCount} prefixes, 0 customer ASNs)`
        );
      } else if (topoProfile === 'tiny_stub' && !ipType.isResidential) {
        tunnelScore += 14;
        tunnelReasons.push(`Unknown tiny stub ASN (${(asnTopology.v4TotalIps || 0).toLocaleString()} IPv4s, 0 customer ASNs)`);
      }
      if (topoIsStub && topoProxyUpstreams.length > 0) {
        tunnelScore += 18;
        tunnelReasons.push(`Stub ASN buys transit from proxy-heavy upstream(s): ${topoProxyUpstreams.join(', ')}`);
      }
      if (ipType.residentialSpoofed) {
        tunnelScore += 32;
        tunnelReasons.push(`Fake Residential / Provider-Type Mismatch (${(ipType.residentialClaims || []).join(', ')})`);
      }
      if (hasBrokerOrLeasedRdap) {
        tunnelScore += 18;
        tunnelReasons.push('RDAP/WHOIS IP-broker or sub-allocated/leased range');
      }
      if (bgpPrefixLen !== null && bgpPrefixLen >= 24 && isIPv4(ip)) {
        tunnelScore += 8;
        tunnelReasons.push(`Standalone small /${bgpPrefixLen} BGP announcement (${prefix})`);
      }
      if (ipType.ispStructure?.code === 'single_isp' && nativeCheck?.status === 'broadcast') {
        tunnelScore += 10;
        tunnelReasons.push('Single-ISP leased block with cross-border broadcast');
      }

      if (hasGenericVpsPtr) {
        tunnelScore += 16;
        tunnelReasons.push(`Default VPS PTR (${ptr})`);
      } else if (!ptr) {
        tunnelScore += 10;
        tunnelReasons.push('Missing PTR on non-residential host');
      } else if (!fcrdnsVerified && !ipType.residentialSpoofed) {
        tunnelScore += 10;
        tunnelReasons.push('Unverified FCrDNS on datacenter/commercial host');
      }

      if (nativeCheck?.status === 'broadcast') {
        tunnelScore += 10;
        tunnelReasons.push(`Cross-border broadcast IP (${nativeCheck.regCountry} -> ${nativeCheck.geoCountry})`);
      }
      if (geoConsensus?.hasDrift) {
        tunnelScore += 8;
        tunnelReasons.push(`GeoIP drift (${(geoConsensus.distinctCountries || []).join(' vs ')})`);
      }
      if (hasTunnelPorts) {
        tunnelScore += 36;
        tunnelReasons.push(`Tunnel / proxy-panel ports: ${openPorts.filter((p) => p.tunnel).map((p) => p.port).join(', ')}`);
      }
      if (hasStealthHighPort) {
        tunnelScore += 24;
        tunnelReasons.push(`Stealth custom high port(s) without HTTP 80: ${openPorts.filter((p) => p.port >= 10000).map((p) => p.port).slice(0, 3).join(', ')}`);
      }
      if (has443OnlyNo80) {
        tunnelScore += 22;
        tunnelReasons.push('443-only HTTPS without HTTP 80 (VLESS-Reality/Trojan/Snell pattern)');
      }
      if (shodanTags.includes('cdn') && !ipType.isCdn && (has443OnlyNo80 || shodanTags.includes('cloud') || hasGenericVpsPtr)) {
        tunnelScore += 30;
        tunnelReasons.push('Spoofed CDN TLS on non-CDN VPS (Shodan cdn tag on VPS — VLESS-Reality / SNI-steal fingerprint)');
      }
      if (hasSelfSignedTag) {
        tunnelScore += 22;
        tunnelReasons.push('Shodan tag: self-signed TLS');
      }
      if (pcRisk !== null && pcRisk >= 66) {
        tunnelScore += 32;
        tunnelReasons.push(`ProxyCheck high risk ${pcRisk}/100`);
      } else if (pcRisk !== null && pcRisk >= 33) {
        tunnelScore += 22;
        tunnelReasons.push(`ProxyCheck risk ${pcRisk}/100`);
      }
      if (ipQueryRiskScore !== null && ipQueryRiskScore >= 50) {
        tunnelScore += 24;
        tunnelReasons.push(`IPQuery high risk score ${ipQueryRiskScore}/100`);
      } else if (ipQueryRiskScore !== null && ipQueryRiskScore >= 25) {
        tunnelScore += 12;
        tunnelReasons.push(`IPQuery elevated risk score ${ipQueryRiskScore}/100`);
      }
      if (vpnNeighbors >= 1) {
        tunnelScore += 34;
        tunnelReasons.push(`${vpnNeighbors} confirmed commercial VPN exit(s) in same /24`);
      }
      if (proxyNeighbors >= 2) {
        tunnelScore += 32;
        tunnelReasons.push(`${proxyNeighbors} active open proxies in same /24`);
      } else if (proxyNeighbors === 1) {
        tunnelScore += 20;
        tunnelReasons.push('1 active open proxy in same /24');
      }
      if (pollutedNeighbors >= 2) {
        tunnelScore += 18;
        tunnelReasons.push(`${pollutedNeighbors} flagged threat/Tor neighbors in same /24`);
      }

      // Anti-false-positive shield for legitimate production websites / CDN edges hosted on mainstream cloud
      const hasCleanShodanHostnames = hostnameList.some((h) => h.includes('.') && !SHODAN_HOSTNAME_PROXY_RE.test(h));
      const hasVerifiedWebIdentity =
        (Boolean(ptr) && !hasGenericVpsPtr && fcrdnsVerified) ||
        (hasCleanShodanHostnames && !hasGenericVpsPtr);
      const isLegitWebHost =
        hasVerifiedWebIdentity &&
        !ipType.residentialSpoofed &&
        !hasBrokerOrLeasedRdap &&
        !topoIsSuspiciousStub &&
        hasStandardWeb &&
        !hasTunnelPorts &&
        !hasStealthHighPort &&
        !hasSelfSignedTag &&
        vpnNeighbors === 0 &&
        proxyNeighbors === 0 &&
        pollutedNeighbors < 2 &&
        (pcRisk === null || pcRisk < 33) &&
        (ipQueryRiskScore === null || ipQueryRiskScore < 25) &&
        !isUltraProxyVpsAsn;
      if (isLegitWebHost) {
        tunnelScore = Math.max(0, tunnelScore - 28);
      }
    } else if ((ipType.isResidential || ipType.isMobile) && (proxyNeighbors >= 1 || (ipQueryRiskScore !== null && ipQueryRiskScore >= 50))) {
      if (proxyNeighbors >= 1) {
        tunnelScore += 42 + Math.min(20, proxyNeighbors * 10);
        tunnelReasons.push(`${proxyNeighbors} active open proxy neighbor(s) in same residential /24 subnet`);
      }
      if (ipQueryRiskScore !== null && ipQueryRiskScore >= 50) {
        tunnelScore += 24;
        tunnelReasons.push(`IPQuery high risk score ${ipQueryRiskScore}/100`);
      }
    }
  }

  tunnelScore = Math.max(0, Math.min(100, tunnelScore));
  // Strict escalation: tunnelScore >= 65 promotes unlisted stealth VPS / fake-residential / suspicious stub proxy directly to confirmed isProxy
  const tunnelEscalated = isDatacenterCandidate && tunnelScore >= 65;
  const isProxy = baseIsProxy || tunnelEscalated;
  const tunnelSuspected = !isProxy && tunnelScore >= 38;

  const isResidentialProxy = Boolean(
    (ipType.isResidential || ipType.isMobile) &&
      (openProxyHit ||
        ipQueryProxy ||
        proxyDnsblHit ||
        pcExplicitProxy ||
        freeIpProxyHit ||
        Boolean(ipqs?.proxy) ||
        resProxyFarmConfirmed ||
        (ipApiProxyTrusted && proxyNeighbors >= 1))
  );

  const vpnProvider =
    (mullvadHit ? `Mullvad VPN (${feedsRes.mullvadVpn.hostname || feedsRes.mullvadVpn.provider})` : null) ||
    (nordVpnHit ? `NordVPN (${feedsRes.nordVpn.hostname || 'exit'})` : null) ||
    (ivpnHit ? `IVPN (${feedsRes.ivpn.hostname || 'exit'})` : null) ||
    (riseupVpnHit ? `Riseup VPN (${feedsRes.riseupVpn.hostname || feedsRes.riseupVpn.location || 'gateway'})` : null) ||
    (tailscaleDerpHit ? `Tailscale DERP Relay (${feedsRes.tailscaleDerp.regionName || feedsRes.tailscaleDerp.hostname || 'relay'})` : null) ||
    (isWarp ? 'Cloudflare WARP' : null) ||
    (isIcloudRelay ? 'Apple iCloud Private Relay' : null) ||
    proxyCheck?.operator?.name ||
    commercialVpnAsnName ||
    (vpnSubnetConfirmed ? `Commercial VPN Subnet (${vpnNeighbors} exits in /24)` : null) ||
    (x4bnetHit && !isTor ? 'Commercial VPN (X4BNet)' : null) ||
    (isVpn && !isTor ? proxyCheck?.provider || org : null);

  let confidence = 0;
  if (feedsRes?.torExitListed || mullvadHit || nordVpnHit || ivpnHit || riseupVpnHit || tailscaleDerpHit || openProxyHit) confidence = 99;
  else if (torRelayHit) confidence = 97;
  else if (isTor || isWarp || isIcloudRelay || (x4bnetHit && isVpn) || commercialVpnAsnName) confidence = 96;
  else if (vpnSubnetConfirmed || resProxyFarmConfirmed) confidence = 90;
  else if (tunnelEscalated) confidence = Math.min(92, Math.max(74, tunnelScore + 8));
  else if (isVpn || isProxy) {
    let c = 72;
    if (x4bnetHit) c += 22;
    if (ipQueryVpn || ipQueryProxy) c += 18;
    if (pcProxyYes) c += 20;
    if (ipApiProxyTrusted) c += 15;
    if (freeIpProxyHit) c += 15;
    if (proxyDnsblHit) c += 18;
    if (hasOpenProxyPorts || hasVpnPorts) c += 18;
    if (ptrVpnHint) c += 15;
    if (ipqs?.vpn || ipqs?.proxy) c += 20;
    confidence = Math.min(98, c);
  } else if (singleWeakSignalGuard) {
    confidence = 46;
  } else if (tunnelSuspected) {
    confidence = Math.min(74, tunnelScore + 8);
  }

  // 4-tier normalized proxy risk level
  let proxyRiskLevel = 'low';
  if (
    isTor ||
    mullvadHit ||
    nordVpnHit ||
    ivpnHit ||
    riseupVpnHit ||
    tailscaleDerpHit ||
    openProxyHit ||
    isWarp ||
    isIcloudRelay ||
    Boolean(commercialVpnAsnName) ||
    vpnSubnetConfirmed ||
    resProxyFarmConfirmed ||
    (isVpn && confidence >= 85) ||
    (baseIsProxy && corroboratingProxyCount >= 2)
  ) {
    proxyRiskLevel = 'confirmed';
  } else if (isVpn || isProxy || tunnelEscalated) {
    proxyRiskLevel = 'high';
  } else if (tunnelSuspected || singleWeakSignalGuard) {
    proxyRiskLevel = 'moderate';
  }

  const evidence = [];
  if (feedsRes?.torExitListed) evidence.push('Tor Project Official Exit List');
  if (torRelayHit && !feedsRes?.torExitListed) evidence.push('Tor Full Network Relay List (Guard / Middle Relay)');
  if (torDnsblHit) evidence.push('tor.dan.me.uk DNSBL (127.0.0.100)');
  if (ipQueryTor) evidence.push('IPQuery Tor flag');
  if (mullvadHit) evidence.push(`Mullvad VPN Official Relay (${feedsRes.mullvadVpn.hostname || 'exit'})`);
  if (nordVpnHit) evidence.push(`NordVPN Official Server (${feedsRes.nordVpn.hostname || 'exit'})`);
  if (ivpnHit) evidence.push(`IVPN Official Relay (${feedsRes.ivpn.hostname || 'exit'})`);
  if (riseupVpnHit) evidence.push(`Riseup VPN Official Gateway (${feedsRes.riseupVpn.hostname || feedsRes.riseupVpn.location || 'exit'})`);
  if (tailscaleDerpHit) evidence.push(`Tailscale Official DERP Relay (${feedsRes.tailscaleDerp.hostname || ''} · ${feedsRes.tailscaleDerp.regionName || 'DERP'})`);
  if (isWarp) evidence.push('Cloudflare WARP egress range (104.28.0.0/16 · 2a09:bac0::/29)');
  if (isIcloudRelay) evidence.push('Apple iCloud Private Relay');
  if (x4bnetHit) evidence.push(`X4BNet Commercial VPN CIDR (${feedsRes.x4bnetVpn.cidr})`);
  if (commercialVpnAsnName) evidence.push(`Commercial VPN / Proxy ASN ${asn} (${commercialVpnAsnName})`);
  if (vpnSubnetConfirmed) evidence.push(`Same /24 Commercial VPN Exit Subnet (${vpnNeighbors} confirmed exits)`);
  if (openProxyHit) evidence.push(`Live Open Proxy (${feedsRes.openProxy.source}: ${feedsRes.openProxy.protocol}${feedsRes.openProxy.port ? `:${feedsRes.openProxy.port}` : ''})`);
  if (ipQueryVpn) evidence.push('IPQuery VPN flag');
  if (ipQueryProxy) evidence.push('IPQuery Proxy flag');
  if (resProxyFarmConfirmed) evidence.push(`Residential Proxy Farm /24 (${proxyNeighbors} active proxy neighbors)`);
  if (pcProxyYes) evidence.push(`ProxyCheck: ${proxyCheck.type || 'Proxy'} (Risk ${proxyCheck.risk ?? '-'})`);
  if (proxyCheck?.operator?.name) evidence.push(`VPN Operator: ${proxyCheck.operator.name}`);
  if (ipApiProxyTrusted) evidence.push('IP-API proxy flag');
  if (freeIpProxyHit) evidence.push('FreeIPAPI proxy flag');
  if (proxyDnsblHit) {
    evidence.push(
      `Proxy DNSBL: ${dnsblList
        .filter((r) => r.listed && (r.category === 'proxy' || r.codeDetails?.some((d) => d.proxyHint)))
        .map((r) => `${r.name} (${(r.rawCodes || []).join(',')})`)
        .join(', ')}`
    );
  }
  if (hasOpenProxyPorts) evidence.push(`Shodan proxy ports: ${openPorts.filter((p) => p.proxy).map((p) => `${p.port}/${p.service}`).join(', ')}`);
  if (hasVpnPorts) evidence.push(`Shodan VPN ports: ${openPorts.filter((p) => p.vpn).map((p) => `${p.port}/${p.service}`).join(', ')}`);
  if (shodanTags.some((t) => ['vpn', 'proxy', 'tor'].includes(t))) evidence.push(`Shodan tags: ${shodanTags.filter((t) => ['vpn', 'proxy', 'tor'].includes(t)).join(', ')}`);
  if (ptrVpnHint) evidence.push(`PTR keyword match: ${ptr}`);
  if (tunnelEscalated) {
    evidence.push(
      `${ipType.residentialSpoofed ? 'Fake-Residential / ' : ''}Strict Unlisted Proxy/Tunnel Escalation (${tunnelScore}/100): ${tunnelReasons.join(' + ')}`
    );
  } else if (tunnelSuspected) {
    evidence.push(`Unlisted IP / Tunnel Heuristics (${tunnelScore}/100): ${tunnelReasons.join(' + ')}`);
  }
  if (ipqs?.vpn || ipqs?.proxy || ipqs?.tor) evidence.push(`IPQualityScore (Fraud ${ipqs.fraud_score})`);

  const proxyType =
    (isTor ? 'TOR' : null) ||
    (isResidentialProxy ? 'Residential Proxy' : null) ||
    (isVpn ? 'VPN' : null) ||
    (openProxyHit ? `${feedsRes.openProxy.protocol} Proxy` : null) ||
    (tunnelEscalated ? (ipType.residentialSpoofed ? 'Fake Residential / VPS Proxy' : 'VPS Proxy / Tunnel') : null) ||
    (isProxy ? proxyCheck?.type || 'Proxy' : null) ||
    (singleWeakSignalGuard ? 'Suspected Proxy (Single Signal)' : null) ||
    (tunnelSuspected ? (ipType.residentialSpoofed ? 'Suspected Fake Residential' : 'Suspected Proxy / Tunnel') : 'None');

  return {
    isProxy,
    isVpn,
    isTor,
    isResidentialProxy,
    tunnelSuspected,
    tunnelEscalated,
    singleWeakSignalGuard,
    proxyRiskLevel,
    tunnelScore,
    confidence,
    isDatacenter: Boolean(ipType.isDatacenter),
    isAnonymous: isProxy || isVpn || isTor || isResidentialProxy || tunnelSuspected,
    vpnProvider,
    proxyType,
    proxyCheckRisk: pcRisk,
    ipQueryRisk: ipQueryRiskScore,
    x4bnetVpn: feedsRes?.x4bnetVpn || { listed: false, cidr: null },
    x4bnetDc: feedsRes?.x4bnetDc || { listed: false, cidr: null },
    ipcatDc: feedsRes?.ipcatDc || { listed: false, vendor: null, range: null },
    officialCloud: feedsRes?.officialCloud || { listed: false, provider: null, region: null, cidr: null },
    mullvadVpn: feedsRes?.mullvadVpn || { listed: false, hostname: null, provider: null, type: null, city: null },
    nordVpn: feedsRes?.nordVpn || { listed: false, hostname: null, provider: null },
    ivpn: feedsRes?.ivpn || { listed: false, hostname: null, provider: null, type: null, city: null },
    riseupVpn: feedsRes?.riseupVpn || { listed: false, hostname: null, provider: null, location: null },
    tailscaleDerp: feedsRes?.tailscaleDerp || { listed: false, hostname: null, provider: null, regionCode: null, regionName: null },
    openProxy: feedsRes?.openProxy || { listed: false, protocol: null, port: null, source: null },
    evidence,
    _flags: { mullvadHit, nordVpnHit, ivpnHit, riseupVpnHit, tailscaleDerpHit, x4bnetHit, openProxyHit, pcRisk, pcTypeLower },
  };
}

function evaluateNativeVsBroadcast({ rdap, geoCountryCode, geoContinentCode, ipType }) {
  const regCountry = rdap?.country ? String(rdap.country).toUpperCase() : null;
  const geoCountry = geoCountryCode ? String(geoCountryCode).toUpperCase() : null;

  if (ipType.isAnycast) {
    return {
      status: 'anycast',
      label: '全球任播 IP (Anycast)',
      isNative: false,
      regCountry,
      geoCountry,
      rir: rdap?.rir || null,
      detail: `BGP Anycast (RIR: ${regCountry || '-'}, PoP: ${geoCountry || '-'})`,
    };
  }

  if (!regCountry || !geoCountry) {
    return {
      status: 'unknown',
      label: '归属地待定',
      isNative: null,
      regCountry,
      geoCountry,
      rir: rdap?.rir || null,
      detail: 'Insufficient RIR or GeoIP data',
    };
  }

  if (regCountry === geoCountry || (regCountry === 'EU' && geoContinentCode === 'EU')) {
    return {
      status: 'native',
      label: '原生 IP (Native)',
      isNative: true,
      regCountry,
      geoCountry,
      rir: rdap?.rir || null,
      detail: `RIR (${regCountry}) === GeoIP (${geoCountry})`,
    };
  }

  return {
    status: 'broadcast',
    label: '广播 IP (Broadcast)',
    isNative: false,
    regCountry,
    geoCountry,
    rir: rdap?.rir || null,
    detail: `RIR ${regCountry} (${rdap?.rir || 'RIR'}) -> GeoIP ${geoCountry}`,
  };
}

/**
 * 8-Scenario Risk Compatibility Matrix:
 * Enforces score = 0 and status = 'unsupported' (regionUnsupported = true) whenever a service does not support the IP's region.
 */
function buildScenarioMatrix({ lang, geo, geoConsensus, ipType, nativeCheck, purity, anonymity, abuse, dnsbl, network, subnet }) {
  const cc = (geo.countryCode || '').toUpperCase();
  const pollutedC = subnet?.level === 'high' || subnet?.level === 'critical';
  const medPollutedC = subnet?.level === 'medium';

  const makeScenario = (id, name, checks) => {
    const unsupportedSet = SERVICE_UNSUPPORTED_REGIONS[id];
    if (cc && unsupportedSet && unsupportedSet.has(cc)) {
      return {
        id,
        name,
        score: 0,
        status: 'unsupported',
        regionUnsupported: true,
        reasons: [bt(lang, 'sc_region_unsupported', { cc })],
      };
    }

    let s = 100;
    const reasons = [];
    let hardBlock = false;
    for (const c of checks) {
      if (c.when) {
        s -= c.penalty;
        if (c.block) hardBlock = true;
        reasons.push(c.reason);
      }
    }
    s = Math.max(0, Math.min(100, Math.round(s)));
    const status = hardBlock || s < 40 ? 'block' : s < 72 ? 'caution' : 'pass';
    if (reasons.length === 0) reasons.push(bt(lang, 'sc_ok'));
    return { id, name, score: s, status, regionUnsupported: false, reasons };
  };

  return [
    makeScenario('openai', 'OpenAI / ChatGPT', [
      { when: anonymity.isTor, penalty: 85, block: true, reason: bt(lang, 'sc_tor') },
      { when: abuse.isAttackSource, penalty: 60, block: true, reason: bt(lang, 'sc_attack') },
      { when: anonymity.isResidentialProxy, penalty: 50, block: true, reason: bt(lang, 'sc_res_proxy') },
      { when: anonymity.isProxy || anonymity.isVpn, penalty: 38, reason: bt(lang, 'sc_proxy_vpn') },
      { when: anonymity.tunnelSuspected, penalty: 18, reason: bt(lang, 'sc_tunnel') },
      { when: ipType.isDatacenter, penalty: 22, reason: bt(lang, 'sc_dc') },
      { when: pollutedC, penalty: 22, reason: bt(lang, 'sc_cseg', { n: subnet.pollutedNeighbors }) },
      { when: geoConsensus.hasDrift, penalty: 10, reason: bt(lang, 'sc_drift') },
    ]),
    makeScenario('claude', 'Claude / Anthropic', [
      { when: anonymity.isTor, penalty: 90, block: true, reason: bt(lang, 'sc_tor') },
      { when: abuse.isAttackSource || dnsbl.listedCount >= 2, penalty: 60, block: true, reason: bt(lang, 'sc_attack') },
      { when: anonymity.isResidentialProxy, penalty: 55, block: true, reason: bt(lang, 'sc_res_proxy') },
      { when: anonymity.isProxy || anonymity.isVpn, penalty: 44, reason: bt(lang, 'sc_proxy_vpn') },
      { when: anonymity.tunnelSuspected, penalty: 22, reason: bt(lang, 'sc_tunnel') },
      { when: ipType.isDatacenter, penalty: 28, reason: bt(lang, 'sc_dc') },
      { when: nativeCheck.status === 'broadcast', penalty: 16, reason: bt(lang, 'sc_broadcast') },
      { when: pollutedC || medPollutedC, penalty: 18, reason: bt(lang, 'sc_cseg', { n: subnet.pollutedNeighbors }) },
    ]),
    makeScenario('google', 'Google / Gemini', [
      { when: anonymity.isTor, penalty: 80, block: true, reason: bt(lang, 'sc_tor') },
      { when: abuse.isAttackSource, penalty: 55, block: true, reason: bt(lang, 'sc_attack') },
      { when: anonymity.isResidentialProxy, penalty: 40, reason: bt(lang, 'sc_res_proxy') },
      { when: anonymity.isProxy || anonymity.isVpn, penalty: 28, reason: bt(lang, 'sc_proxy_vpn') },
      { when: anonymity.tunnelSuspected, penalty: 14, reason: bt(lang, 'sc_tunnel') },
      { when: ipType.isDatacenter, penalty: 18, reason: bt(lang, 'sc_dc') },
      { when: pollutedC, penalty: 20, reason: bt(lang, 'sc_cseg', { n: subnet.pollutedNeighbors }) },
      { when: geoConsensus.hasDrift, penalty: 12, reason: bt(lang, 'sc_drift') },
    ]),
    makeScenario('tiktok', 'TikTok', [
      { when: anonymity.isTor || anonymity.isProxy || anonymity.isVpn || anonymity.isResidentialProxy, penalty: 68, block: true, reason: bt(lang, 'sc_proxy_vpn') },
      { when: anonymity.tunnelSuspected, penalty: 26, reason: bt(lang, 'sc_tunnel') },
      { when: ipType.isDatacenter, penalty: 42, reason: bt(lang, 'sc_dc') },
      { when: ipType.isAnycast, penalty: 30, reason: bt(lang, 'sc_anycast') },
      { when: nativeCheck.status === 'broadcast', penalty: 26, reason: bt(lang, 'sc_broadcast') },
      { when: geoConsensus.hasDrift, penalty: 18, reason: bt(lang, 'sc_drift') },
      { when: pollutedC || medPollutedC, penalty: 22, reason: bt(lang, 'sc_cseg', { n: subnet.pollutedNeighbors }) },
      { when: dnsbl.listedCount > 0 || abuse.isAbuser, penalty: 25, reason: bt(lang, 'sc_dnsbl', { n: dnsbl.listedCount }) },
    ]),
    makeScenario('netflix', 'Netflix / Streaming', [
      { when: anonymity.isTor || anonymity.isProxy || anonymity.isVpn || anonymity.isResidentialProxy, penalty: 68, block: true, reason: bt(lang, 'sc_proxy_vpn') },
      { when: anonymity.tunnelSuspected, penalty: 24, reason: bt(lang, 'sc_tunnel') },
      { when: ipType.isDatacenter, penalty: 38, reason: bt(lang, 'sc_dc') },
      { when: ipType.isAnycast, penalty: 28, reason: bt(lang, 'sc_anycast') },
      { when: nativeCheck.status === 'broadcast', penalty: 22, reason: bt(lang, 'sc_broadcast') },
      { when: pollutedC, penalty: 15, reason: bt(lang, 'sc_cseg', { n: subnet.pollutedNeighbors }) },
    ]),
    makeScenario('payment', 'PayPal / Stripe', [
      { when: cc === 'CN', penalty: 32, reason: bt(lang, 'sc_cn_stripe') },
      { when: anonymity.isTor || anonymity.isProxy || anonymity.isVpn || anonymity.isResidentialProxy, penalty: 75, block: true, reason: bt(lang, 'sc_proxy_vpn') },
      { when: anonymity.tunnelSuspected, penalty: 24, reason: bt(lang, 'sc_tunnel') },
      { when: abuse.isAttackSource || abuse.isAbuser || dnsbl.listedCount > 0, penalty: 60, block: true, reason: bt(lang, 'sc_dnsbl', { n: dnsbl.listedCount }) },
      { when: ipType.isDatacenter, penalty: 35, reason: bt(lang, 'sc_dc') },
      { when: ipType.isAnycast, penalty: 25, reason: bt(lang, 'sc_anycast') },
      { when: nativeCheck.status === 'broadcast', penalty: 20, reason: bt(lang, 'sc_broadcast') },
      { when: pollutedC || medPollutedC, penalty: 20, reason: bt(lang, 'sc_cseg', { n: subnet.pollutedNeighbors }) },
    ]),
    makeScenario('ecommerce', 'Amazon / E-Commerce', [
      { when: anonymity.isTor || anonymity.isProxy || anonymity.isVpn || anonymity.isResidentialProxy, penalty: 72, block: true, reason: bt(lang, 'sc_proxy_vpn') },
      { when: anonymity.tunnelSuspected, penalty: 22, reason: bt(lang, 'sc_tunnel') },
      { when: ipType.isDatacenter, penalty: 36, reason: bt(lang, 'sc_dc') },
      { when: ipType.isAnycast, penalty: 26, reason: bt(lang, 'sc_anycast') },
      { when: nativeCheck.status === 'broadcast', penalty: 22, reason: bt(lang, 'sc_broadcast') },
      { when: pollutedC || medPollutedC, penalty: 22, reason: bt(lang, 'sc_cseg', { n: subnet.pollutedNeighbors }) },
      { when: purity.score < 70, penalty: 18, reason: bt(lang, 'sc_dc') },
    ]),
    makeScenario('smtp', 'SMTP / Email Delivery', [
      { when: abuse.threatFeeds?.spamhausDrop?.listed, penalty: 90, block: true, reason: bt(lang, 'sc_attack') },
      { when: dnsbl.listedCount >= 2, penalty: 70, block: true, reason: bt(lang, 'sc_dnsbl', { n: dnsbl.listedCount }) },
      { when: dnsbl.listedCount === 1, penalty: 42, reason: bt(lang, 'sc_dnsbl', { n: 1 }) },
      { when: dnsbl.listedCount === 0 && (dnsbl.suspiciousCount || 0) > 0, penalty: 16, reason: bt(lang, 'sc_dnsbl_suspicious') },
      { when: ipType.isPublicDns || dnsbl.results?.some((r) => r.zone === 'dnsbl.spfbl.net' && r.status === 'attribute' && r.rawCodes?.includes('127.0.0.4')), penalty: 20, reason: bt(lang, 'sc_non_mail') },
      { when: !network.ptr, penalty: 24, reason: bt(lang, 'sc_noptr') },
      { when: network.ptr && !network.fcrdnsVerified, penalty: 18, reason: bt(lang, 'sc_fcrdns') },
      { when: ipType.isResidential || ipType.isMobile, penalty: 28, reason: bt(lang, 'sc_res_smtp') },
      { when: abuse.stopForumSpam?.appears, penalty: 22, reason: bt(lang, 'sc_dnsbl', { n: 1 }) },
    ]),
  ];
}

function buildRecommendations({ lang, nativeCheck, anonymity, abuse, dnsbl, geoConsensus, bgpSecurity, subnet, network }) {
  const tips = [];
  if (abuse.threatFeeds?.spamhausDrop?.listed) {
    tips.push({
      severity: 'danger',
      title: bt(lang, 'rec_drop_t'),
      detail: bt(lang, 'rec_drop_d', { cidr: abuse.threatFeeds.spamhausDrop.cidr }),
    });
  }
  if (bgpSecurity?.status === 'invalid') {
    tips.push({
      severity: 'danger',
      title: bt(lang, 'rec_rpki_t'),
      detail: bt(lang, 'rec_rpki_d', { origin: bgpSecurity.origin }),
    });
  }
  if (abuse.isAttackSource) {
    tips.push({ severity: 'danger', title: bt(lang, 'rec_atk_t'), detail: bt(lang, 'rec_atk_d') });
  }
  if ((abuse.shodan?.cves?.length || 0) > 0) {
    tips.push({
      severity: 'danger',
      title: bt(lang, 'rec_cve_t', { n: abuse.shodan.cves.length }),
      detail: bt(lang, 'rec_cve_d'),
    });
  }
  if (subnet?.level === 'high' || subnet?.level === 'critical') {
    tips.push({
      severity: 'warn',
      title: bt(lang, 'rec_cseg_t', { n: subnet.pollutedNeighbors }),
      detail: bt(lang, 'rec_cseg_d', { cidr: subnet.cidr24 }),
    });
  }
  if (anonymity.isTor || anonymity.isProxy || anonymity.isVpn || anonymity.isResidentialProxy || anonymity.tunnelSuspected) {
    tips.push({ severity: 'warn', title: bt(lang, 'rec_anon_t'), detail: bt(lang, 'rec_anon_d') });
  }
  if (nativeCheck.status === 'broadcast') {
    tips.push({
      severity: 'warn',
      title: bt(lang, 'rec_bcast_t'),
      detail: bt(lang, 'rec_bcast_d', { reg: nativeCheck.regCountry, geo: nativeCheck.geoCountry }),
    });
  }
  if (geoConsensus.hasDrift) {
    tips.push({
      severity: 'info',
      title: bt(lang, 'rec_drift_t'),
      detail: bt(lang, 'rec_drift_d', { list: geoConsensus.distinctCountries.join(' / ') }),
    });
  }
  if (dnsbl.listedCount > 0) {
    tips.push({
      severity: 'warn',
      title: bt(lang, 'rec_dnsbl_t', { n: dnsbl.listedCount }),
      detail: bt(lang, 'rec_dnsbl_d', { list: dnsbl.results.filter((r) => r.listed).map((r) => r.name).join(', ') }),
    });
  }
  if (network.ptr && !network.fcrdnsVerified) {
    tips.push({
      severity: 'info',
      title: bt(lang, 'rec_fcrdns_t'),
      detail: bt(lang, 'rec_fcrdns_d', { ptr: network.ptr }),
    });
  }
  if (tips.length === 0) {
    tips.push({ severity: 'ok', title: bt(lang, 'rec_ok_t'), detail: bt(lang, 'rec_ok_d') });
  }
  return tips;
}

export async function analyzeTarget(rawTarget, options = {}) {
  const lang = normalizeLang(options.lang);
  const isEdge = Boolean(options.isEdge);
  const input = String(rawTarget || '').trim();
  if (!input) {
    throw new Error(lang === 'en' ? 'Please enter a valid IPv4, IPv6, or domain' : '请输入有效的 IPv4、IPv6 地址或域名');
  }

  let ip = input;
  let resolvedFrom = null;
  let allResolvedIps = null;

  if (!isIP(ip)) {
    const cleanDomain = ip.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
    if (!/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(cleanDomain)) {
      throw new Error(`Invalid IP or domain: ${input}`);
    }
    const dnsResult = await resolveDomainToIPs(cleanDomain);
    const candidates = [...dnsResult.ipv4, ...dnsResult.ipv6];
    if (candidates.length === 0) {
      throw new Error(`DNS resolution failed: ${cleanDomain}`);
    }
    ip = dnsResult.ipv4[0] || dnsResult.ipv6[0];
    resolvedFrom = cleanDomain;
    allResolvedIps = { ipv4: dnsResult.ipv4, ipv6: dnsResult.ipv6 };
  }

  const env = options.env || (typeof process !== 'undefined' ? process.env : {});
  const keys = {
    abuseipdb: env.ABUSEIPDB_API_KEY || '',
    ipqs: env.IPQS_API_KEY || '',
    virustotal: env.VIRUSTOTAL_API_KEY || '',
    proxycheck: env.PROXYCHECK_API_KEY || '',
  };

  const cacheKey = `${ip}|${lang}|v4.0`;
  if (!options.fresh && reportCache.has(cacheKey)) {
    const cached = reportCache.get(cacheKey);
    if (Date.now() - cached.ts < CACHE_TTL_MS) {
      return {
        ...cached.report,
        cached: true,
        resolvedFrom: resolvedFrom || cached.report.resolvedFrom,
        allResolvedIps: allResolvedIps || cached.report.allResolvedIps,
      };
    }
  }

  const startedAt = Date.now();
  const special = checkSpecialIp(ip);
  if (special.special) {
    return buildSpecialIpReport(ip, special.label, resolvedFrom, allResolvedIps);
  }

  const skippedRes = { ok: false, skipped: true, latencyMs: 0, data: null, error: 'skipped' };
  const feedsWarmAtStart = areFeedsWarm();
  const wave2AWarmAtStart = areWave2AWarm();
  const wave2BWarmAtStart = areWave2BWarm();
  const wave2CWarmAtStart = areWave2CWarm();
  // Progressive 4-Wave CF Workers Free 50-subrequest budget (29 fixed non-feed subrequests):
  // Cold: Wave 1 (18) + 29 = 47 <= 50; Direct headless fallback hydrates at most ONE cold Wave-2 bucket (<= 18 + 29 = 47).
  // On browser visit, /api/self pre-warms ALL 3 Wave-2 buckets (49 fetches, 0 redirects) in its own 50-subrequest budget!
  const includeWave2A = !isEdge || wave2AWarmAtStart || feedsWarmAtStart;
  const includeWave2B = !isEdge || wave2BWarmAtStart || (feedsWarmAtStart && wave2AWarmAtStart);
  const includeWave2C = !isEdge || wave2CWarmAtStart || (feedsWarmAtStart && wave2AWarmAtStart && wave2BWarmAtStart);

  // Chain RPKI + PeeringDB ASN network-type lookup, and conditionally run RIPEstat BGP Topology profiling for unknown ASNs
  const ripeNetAndRpkiPromise = fetchRipeNetworkInfo(ip).then(async (netRes) => {
    const originAsn = netRes.ok ? normalizeAsn(netRes.data?.asns?.[0]) : null;
    const bgpPrefix = netRes.ok ? netRes.data?.prefix : null;
    if (originAsn) {
      const [rpkiRes, peeringRes] = await Promise.all([
        bgpPrefix
          ? fetchRipeRpki(originAsn, bgpPrefix)
          : Promise.resolve({ ok: false, skipped: true, latencyMs: 0, data: null, error: 'No BGP prefix' }),
        fetchPeeringDbAsn(originAsn),
      ]);
      const shouldProfileTopology =
        !isKnownCatalogAsn(originAsn) &&
        !peeringRes?.data?.found &&
        (!isEdge || (feedsWarmAtStart && wave2AWarmAtStart && wave2BWarmAtStart && wave2CWarmAtStart));
      const topoRes = shouldProfileTopology
        ? await fetchRipeAsnTopology(originAsn)
        : { ok: false, skipped: true, latencyMs: 0, data: null, error: 'skipped' };
      return { netRes, rpkiRes, peeringRes, topoRes };
    }
    return {
      netRes,
      rpkiRes: { ok: false, skipped: true, latencyMs: 0, data: null, error: 'No BGP prefix' },
      peeringRes: { ok: false, skipped: true, latencyMs: 0, data: null, error: 'No ASN' },
      topoRes: { ok: false, skipped: true, latencyMs: 0, data: null, error: 'No ASN' },
    };
  });

  // Launch parallel probes (on Cloudflare Workers edge, stays strictly under 50-subrequest budget)
  const [
    ipApiRes,
    ipSbRes,
    geoJsRes,
    ipQueryRes,
    freeIpRes,
    ipLocRes,
    ipWhoRes,
    ipApiIsRes,
    ipInfoRes,
    proxyCheckRes,
    shodanRes,
    sansRes,
    sfsRes,
    ripePair,
    ripeWhoisRes,
    rdnsRes,
    dnsblRes,
    dnswlRes,
    mailspikeWlRes,
    feedsRes,
    abuseIpdbRes,
    ipqsRes,
    vtRes,
  ] = await Promise.all([
    fetchIpApi(ip, lang),
    fetchIpSb(ip),
    fetchGeoJs(ip),
    fetchIpQuery(ip),
    isEdge ? Promise.resolve(skippedRes) : fetchFreeIpApi(ip),
    isEdge ? Promise.resolve(skippedRes) : fetchIpLocation(ip),
    isEdge ? Promise.resolve(skippedRes) : fetchIpWhoIs(ip),
    isEdge ? Promise.resolve(skippedRes) : fetchIpApiIs(ip),
    isEdge ? Promise.resolve(skippedRes) : fetchIpInfo(ip),
    !isEdge || keys.proxycheck ? fetchProxyCheck(ip, keys.proxycheck) : Promise.resolve(skippedRes),
    fetchShodanInternetDB(ip),
    isEdge ? Promise.resolve(skippedRes) : fetchSansIsc(ip),
    fetchStopForumSpam(ip),
    ripeNetAndRpkiPromise,
    fetchRipeWhois(ip),
    reverseDns(ip),
    checkDnsbls(ip, { skipTxt: Boolean(options.skipDnsblTxt) }),
    checkDnswl(ip),
    checkMailspikeWl(ip),
    checkThreatFeeds(ip, { includeWave2A, includeWave2B, includeWave2C }),
    fetchAbuseIPDB(ip, keys.abuseipdb),
    fetchIPQS(ip, keys.ipqs),
    fetchVirusTotal(ip, keys.virustotal),
  ]);

  const { netRes: ripeNetRes, rpkiRes, peeringRes, topoRes } = ripePair;

  const ipApi = ipApiRes.ok ? ipApiRes.data : null;
  const ipSb = ipSbRes.ok ? ipSbRes.data : null;
  const geoJs = geoJsRes.ok ? geoJsRes.data : null;
  const ipQuery = ipQueryRes.ok ? ipQueryRes.data : null;
  const peeringDb = peeringRes?.ok ? peeringRes.data : null;
  const asnTopology = topoRes?.ok ? topoRes.data : null;
  const freeIp = freeIpRes.ok ? freeIpRes.data : null;
  const ipLoc = ipLocRes.ok ? ipLocRes.data : null;
  const ipWho = ipWhoRes.ok ? ipWhoRes.data : null;
  const ipApiIs = ipApiIsRes.ok ? ipApiIsRes.data : null;
  const ipInfo = ipInfoRes.ok ? ipInfoRes.data : null;
  const proxyCheck = proxyCheckRes.ok ? proxyCheckRes.data : null;
  const shodan = shodanRes.ok ? shodanRes.data : null;
  const sans = sansRes.ok ? sansRes.data : null;
  const sfs = sfsRes.ok ? sfsRes.data : null;
  const ripeNet = ripeNetRes.ok ? ripeNetRes.data : null;
  const rpki = rpkiRes.ok ? rpkiRes.data : null;
  const rdap = ripeWhoisRes.ok ? ripeWhoisRes.data : null;
  const abuseIpdb = abuseIpdbRes.ok ? abuseIpdbRes.data : null;
  const ipqs = ipqsRes.ok ? ipqsRes.data : null;
  const vt = vtRes.ok ? vtRes.data : null;

  // Multi-database GeoIP Consensus
  const geoConsensus = buildGeoConsensus({ ipApi, ipSb, geoJs, ipQuery, freeIp, ipLoc, proxyCheck, ipWho, ipInfo });

  const countryCode =
    geoConsensus.consensusCode ||
    (ipApi?.countryCode || ipSb?.country_code || geoJs?.country_code || ipQuery?.location?.country_code || freeIp?.countryCode || proxyCheck?.isocode || '').toUpperCase() ||
    null;
  const country = ipApi?.country || ipSb?.country || geoJs?.country || ipQuery?.location?.country || freeIp?.countryName || ipWho?.country || proxyCheck?.country || countryCode || 'Unknown';
  const region = ipApi?.regionName || ipSb?.region || geoJs?.region || ipQuery?.location?.state || freeIp?.regionName || ipWho?.region || proxyCheck?.region || '';
  const city = ipApi?.city || ipSb?.city || geoJs?.city || ipQuery?.location?.city || freeIp?.cityName || ipWho?.city || proxyCheck?.city || '';
  const continent = ipApi?.continent || freeIp?.continent || ipWho?.continent || proxyCheck?.continent || '';
  const continentCode = ipApi?.continentCode || ipSb?.continent_code || geoJs?.continent_code || freeIp?.continentCode || '';

  const lat = ipApi?.lat ?? ipSb?.latitude ?? (geoJs?.latitude ? Number(geoJs.latitude) : null) ?? ipQuery?.location?.latitude ?? freeIp?.latitude ?? proxyCheck?.latitude ?? null;
  const lon = ipApi?.lon ?? ipSb?.longitude ?? (geoJs?.longitude ? Number(geoJs.longitude) : null) ?? ipQuery?.location?.longitude ?? freeIp?.longitude ?? proxyCheck?.longitude ?? null;
  const timezone = ipApi?.timezone || ipSb?.timezone || geoJs?.timezone || ipQuery?.location?.timezone || ipWho?.timezone?.id || proxyCheck?.timezone || null;
  const rawUtcOffset =
    (typeof ipApi?.offset === 'number' ? formatOffset(ipApi.offset) : null) ||
    (typeof ipSb?.offset === 'number' ? formatOffset(ipSb.offset) : null) ||
    ipWho?.timezone?.utc ||
    null;
  const utcOffset = rawUtcOffset ? (rawUtcOffset.startsWith('UTC') ? rawUtcOffset : `UTC${rawUtcOffset}`) : null;

  const asn =
    normalizeAsn(proxyCheck?.asn) ||
    normalizeAsn(ipApi?.as) ||
    normalizeAsn(ipSb?.asn) ||
    normalizeAsn(ipQuery?.isp?.asn) ||
    normalizeAsn(geoJs?.asn) ||
    normalizeAsn(freeIp?.asn) ||
    normalizeAsn(ripeNet?.asns?.[0]) ||
    null;

  const isp = ipApi?.isp || ipSb?.isp || ipQuery?.isp?.isp || ipLoc?.isp || ipWho?.connection?.isp || proxyCheck?.provider || geoJs?.organization_name || 'Unknown';
  const org = ipApi?.org || ipSb?.organization || ipQuery?.isp?.org || freeIp?.asnOrganization || geoJs?.organization_name || proxyCheck?.organisation || rdap?.org || isp;
  const prefix = ripeNet?.prefix || proxyCheck?.range || rdap?.inetnum || null;
  const ptr = rdnsRes?.ptr || ipApi?.reverse || proxyCheck?.hostname || ipInfo?.hostname || ipApiIs?.hostname || null;

  // Provider-Authoritative IP Type & Dual-ISP Classification
  const ipType = classifyIpType({
    ip,
    ipApi,
    ipWho,
    ipInfo,
    ipSb,
    geoJs,
    ipQuery,
    peeringDb,
    asnTopology,
    proxyCheck,
    shodan,
    rdap,
    dnsbl: dnsblRes,
    feedsRes,
    ptr,
    orgText: `${isp} ${org} ${ipApi?.asname || ''}`,
    asn,
  });

  // Native vs Broadcast IP
  const nativeCheck = evaluateNativeVsBroadcast({
    rdap,
    geoCountryCode: countryCode,
    geoContinentCode: continentCode,
    ipType,
  });

  // BGP RPKI Security
  const bgpSecurity = {
    status: rpki?.status || 'unknown',
    label:
      rpki?.status === 'valid'
        ? 'RPKI ROA Valid'
        : rpki?.status === 'invalid'
          ? 'RPKI Invalid'
          : 'RPKI Unknown',
    prefix: rpki?.prefix || prefix,
    origin: rpki?.origin ? `AS${rpki.origin}` : asn,
    roaCount: rpki?.roas?.length || 0,
  };

  // Shodan Port / Tag / CVE enrichment
  const openPorts = (shodan?.ports || []).map((port) => {
    const meta = RISKY_PORTS[port] || { service: 'Unknown', risky: false };
    return { port, ...meta };
  });
  const riskyPorts = openPorts.filter((p) => p.risky);
  const shodanTags = (shodan?.tags || []).map((t) => String(t).toLowerCase());
  const cves = shodan?.vulns || [];

  // =========================================================================
  // 5-Layer Strict Proxy / VPN / Tor / Residential Proxy / VPS Tunnel Engine
  // =========================================================================
  const anonEval = evaluateAnonymity({
    ip,
    asn,
    org,
    ptr,
    prefix,
    rdap,
    asnTopology,
    fcrdnsVerified: Boolean(rdnsRes?.fcrdnsVerified),
    ipType,
    nativeCheck,
    geoConsensus,
    ipApi,
    ipQuery,
    freeIp,
    proxyCheck,
    ipqs,
    dnsblRes,
    feedsRes,
    openPorts,
    shodanTags,
    shodanHostnames: shodan?.hostnames || [],
  });

  const {
    isProxy,
    isVpn,
    isTor,
    isResidentialProxy,
    tunnelSuspected,
    tunnelEscalated,
    singleWeakSignalGuard,
    tunnelScore,
    vpnProvider,
    _flags: { mullvadHit, nordVpnHit, ivpnHit, riseupVpnHit, tailscaleDerpHit, x4bnetHit, openProxyHit, pcRisk, pcTypeLower },
  } = anonEval;

  const isCompromised =
    pcTypeLower.includes('compromised') ||
    Boolean(feedsRes.emergingThreatsCompromised) ||
    Boolean(feedsRes.criticalPathCompromisedListed) ||
    Boolean(feedsRes.feodoBotnetC2) ||
    Boolean(feedsRes.c2Intel?.listed) ||
    shodanTags.includes('compromised') ||
    shodanTags.includes('malware') ||
    shodanTags.includes('botnet') ||
    dnsblRes.results.some((r) => r.listed && r.category === 'botnet');

  // Abuse & Attack Synthesis
  const sansCount = Number(sans?.count) || 0;
  const sansAttacks = Number(sans?.attacks) || 0;
  const sfsAppears = Boolean(sfs?.appears);
  const sfsConfidence = Number(sfs?.confidence) || 0;
  const sfsFrequency = Number(sfs?.frequency) || 0;
  const attackDnsblHits = dnsblRes.results.filter((r) => r.listed && (r.category === 'attack' || r.category === 'botnet'));
  const abuseDnsblHits = dnsblRes.results.filter((r) => r.listed && r.category === 'abuse');
  const abuseIpdbScore = Number(abuseIpdb?.abuseConfidenceScore) || 0;
  const vtMalicious = Number(vt?.stats?.malicious) || 0;
  const subnet = feedsRes.subnetContamination;

  const isAttackSource =
    Boolean(feedsRes.blocklistDeActiveAttacker) ||
    Boolean(feedsRes.cinsArmyThreatActor) ||
    Boolean(feedsRes.emergingThreatsCompromised) ||
    Boolean(feedsRes.criticalPathCompromisedListed) ||
    Boolean(feedsRes.ipsumListed) ||
    Boolean(feedsRes.greenSnowAttacker) ||
    Boolean(feedsRes.feodoBotnetC2) ||
    Boolean(feedsRes.c2Intel?.listed) ||
    Boolean(feedsRes.abuseipdbS100Listed) ||
    Boolean(feedsRes.romain40kListed) ||
    Boolean(feedsRes.threatviewListed) ||
    Boolean(feedsRes.binaryDefenseListed) ||
    Boolean(feedsRes.bruteforceBlockerListed) ||
    Boolean(feedsRes.cybercrimeListed) ||
    Boolean(feedsRes.spamhausDrop?.listed) ||
    Boolean(feedsRes.fireholL1?.listed) ||
    Boolean(feedsRes.fireholL2?.listed) ||
    Boolean(feedsRes.fireholL3?.listed) ||
    Boolean(feedsRes.fireholL4?.listed) ||
    Boolean(feedsRes.fireholWebserver?.listed) ||
    Boolean(feedsRes.fireholWebclient?.listed) ||
    Boolean(feedsRes.dshieldTop20?.listed) ||
    attackDnsblHits.length > 0 ||
    sansAttacks > 0 ||
    sansCount > 0 ||
    isCompromised ||
    vtMalicious > 0;

  const isAbuser =
    abuseDnsblHits.length > 0 ||
    sfsAppears ||
    Boolean(feedsRes.fireholAbusers30d?.listed) ||
    Boolean(feedsRes.stopforumspam180dListed || feedsRes.stopforumspam30dListed) ||
    Boolean(feedsRes.cleantalk30dListed) ||
    Boolean(feedsRes.botScout30dListed) ||
    abuseIpdbScore >= 25 ||
    Boolean(ipqs?.recent_abuse) ||
    Number(proxyCheck?.risk || 0) >= 66;

  // Authoritative Whitelist / Trust-List Synthesis (DNSWL.org + Mailspike WL + Official CDN/Platform/Payment/Monitoring/Crawler/Public DNS)
  const whitelistMatches = [];
  if (KNOWN_PUBLIC_DNS_MAP[ip.toLowerCase()]) {
    whitelistMatches.push({
      source: 'Verified Public DNS Registry',
      category: 'public_dns',
      detail: KNOWN_PUBLIC_DNS_MAP[ip.toLowerCase()].vendor,
      trust: 'high',
    });
  }
  if (feedsRes.verifiedCrawler?.listed) {
    whitelistMatches.push({
      source: 'Official Search / AI Crawler Whitelist',
      category: 'crawler',
      detail: `${feedsRes.verifiedCrawler.bot} (${feedsRes.verifiedCrawler.cidr})`,
      trust: 'high',
    });
  }
  for (const inf of feedsRes.officialWhitelistInfra || []) {
    whitelistMatches.push({
      source:
        inf.category === 'cdn'
          ? 'Official CDN Edge Whitelist'
          : inf.category === 'monitoring'
            ? 'Official Monitoring Probe Whitelist'
            : 'Official Platform / Payment Whitelist',
      category: inf.category,
      detail: `${inf.name} (${inf.cidr})`,
      trust: 'high',
    });
  }
  if (dnswlRes?.listed) {
    whitelistMatches.push({
      source: 'DNSWL.org (list.dnswl.org)',
      category: 'dnswl',
      detail: `${dnswlRes.categoryLabel} · ${dnswlRes.trustLabel} (${dnswlRes.rawCode})`,
      trust: dnswlRes.trustLevel >= 2 ? 'high' : dnswlRes.trustLevel === 1 ? 'medium' : 'listed',
    });
  }
  if (mailspikeWlRes?.listed) {
    whitelistMatches.push({
      source: 'Mailspike Whitelist (wl.mailspike.net)',
      category: 'mailspike_wl',
      detail: `${mailspikeWlRes.trustLabel} (${mailspikeWlRes.rawCode})`,
      trust: mailspikeWlRes.trust || 'medium',
    });
  }
  const whitelistObj = {
    isWhitelisted: whitelistMatches.length > 0,
    matchCount: whitelistMatches.length,
    trustLevel: whitelistMatches.some((m) => m.trust === 'high')
      ? 'high'
      : whitelistMatches.some((m) => m.trust === 'medium')
        ? 'medium'
        : whitelistMatches.length > 0
          ? 'listed'
          : 'none',
    primaryLabel: whitelistMatches[0]?.detail || null,
    dnswl: dnswlRes,
    mailspikeWl: mailspikeWlRes,
    matches: whitelistMatches,
  };

  const attackEvidence = [];
  if (feedsRes.spamhausDrop?.listed) attackEvidence.push(`Spamhaus DROP (${feedsRes.spamhausDrop.cidr} ${feedsRes.spamhausDrop.sbl || ''})`);
  if (feedsRes.fireholL1?.listed) attackEvidence.push(`FireHOL L1 (${feedsRes.fireholL1.cidr})`);
  if (feedsRes.fireholL2?.listed) attackEvidence.push(`FireHOL L2 (${feedsRes.fireholL2.cidr})`);
  if (feedsRes.fireholL3?.listed) attackEvidence.push(`FireHOL L3 30d (${feedsRes.fireholL3.cidr})`);
  if (feedsRes.fireholL4?.listed) attackEvidence.push(`FireHOL L4 Extended (${feedsRes.fireholL4.cidr})`);
  if (feedsRes.fireholWebserver?.listed) attackEvidence.push(`FireHOL Webserver Attack (${feedsRes.fireholWebserver.cidr})`);
  if (feedsRes.fireholWebclient?.listed) attackEvidence.push(`FireHOL Webclient Malware (${feedsRes.fireholWebclient.cidr})`);
  if (feedsRes.dshieldTop20?.listed) attackEvidence.push(`SANS DShield Top 20 Attacking Subnet (${feedsRes.dshieldTop20.cidr})`);
  if (feedsRes.feodoBotnetC2) attackEvidence.push('abuse.ch Feodo Botnet C2');
  if (feedsRes.c2Intel?.listed) attackEvidence.push(`C2IntelFeeds 30d Active C2 (${feedsRes.c2Intel.ioc})`);
  if (feedsRes.cybercrimeListed) attackEvidence.push('Cybercrime Tracker Malware / C2');
  if (feedsRes.abuseipdbS100Listed) attackEvidence.push('AbuseIPDB 100%-Confidence 60d Community Blocklist');
  if (feedsRes.romain40kListed) attackEvidence.push('RomainMarcoux Malicious IP (40k Active Threat Feed)');
  if (feedsRes.criticalPathCompromisedListed) attackEvidence.push('CriticalPath Compromised Hosts Feed');
  if (feedsRes.threatviewListed) attackEvidence.push('ThreatView High-Confidence Threat Feed');
  if (feedsRes.binaryDefenseListed) attackEvidence.push('BinaryDefense Artillery Banlist');
  if (feedsRes.bruteforceBlockerListed) attackEvidence.push('BruteForceBlocker SSH Attacker List');
  if (feedsRes.emergingThreatsCompromised) attackEvidence.push('Proofpoint Emerging Threats Compromised');
  if (feedsRes.blocklistDeActiveAttacker) attackEvidence.push('Blocklist.de 48h Active Attackers');
  if (feedsRes.cinsArmyThreatActor) attackEvidence.push('CINS Army Threat Actors');
  if (feedsRes.ipsumListed) attackEvidence.push('IPsum Level 2+ Multi-Feed Block');
  if (feedsRes.greenSnowAttacker) attackEvidence.push('GreenSnow Active Attackers');
  if (sansAttacks > 0 || sansCount > 0) attackEvidence.push(`SANS ISC: ${sansCount} packets / ${sansAttacks} targets`);
  if (attackDnsblHits.length > 0) attackEvidence.push(`Attack DNSBL: ${attackDnsblHits.map((h) => h.name).join(', ')}`);
  if (isCompromised) attackEvidence.push('Compromised / Botnet / C2 indicator');
  if (cves.length > 0) attackEvidence.push(`Shodan: ${cves.length} public CVEs`);
  if (vtMalicious > 0) attackEvidence.push(`VirusTotal: ${vtMalicious} malicious engines`);

  const abuseEvidence = [];
  if (abuseDnsblHits.length > 0) abuseEvidence.push(`Abuse DNSBL: ${abuseDnsblHits.map((h) => h.name).join(', ')}`);
  if (sfsAppears) abuseEvidence.push(`StopForumSpam: ${sfsFrequency} reports (${sfsConfidence.toFixed(1)}%)`);
  if (feedsRes.fireholAbusers30d?.listed) abuseEvidence.push(`FireHOL Abusers 30d (${feedsRes.fireholAbusers30d.cidr})`);
  if ((feedsRes.stopforumspam180dListed || feedsRes.stopforumspam30dListed) && !sfsAppears) abuseEvidence.push('StopForumSpam 180d Bulk Spammer List');
  if (feedsRes.cleantalk30dListed) abuseEvidence.push('CleanTalk 30d Spam & Bot Abuse List');
  if (feedsRes.botScout30dListed) abuseEvidence.push('BotScout 30d Automated Spam-Bot List');
  if (abuseIpdbScore > 0) abuseEvidence.push(`AbuseIPDB: ${abuseIpdbScore}% (${abuseIpdb.totalReports} reports)`);
  if (ipqs?.recent_abuse) abuseEvidence.push('IPQualityScore recent abuse');

  // Transparent Purity Score Calculation v3.1
  let purityScore = 100;
  const factors = [];
  const deduct = (amount, label, category, detail) => {
    if (amount <= 0) return;
    purityScore -= amount;
    factors.push({ label, impact: -amount, category, detail });
  };

  if (isTor) {
    if (feedsRes.torExitListed || !feedsRes.torRelayListed) {
      deduct(45, bt(lang, 'f_tor_l'), 'anonymity', bt(lang, 'f_tor_d'));
    } else {
      deduct(38, bt(lang, 'f_tor_relay_l'), 'anonymity', bt(lang, 'f_tor_relay_d'));
    }
  } else if (mullvadHit) {
    deduct(36, bt(lang, 'f_mullvad_l'), 'anonymity', bt(lang, 'f_mullvad_d', { host: feedsRes.mullvadVpn.hostname || 'exit' }));
  } else if (nordVpnHit) {
    deduct(36, bt(lang, 'f_vpn_l'), 'anonymity', bt(lang, 'f_vpn_d', { extra: ` (NordVPN ${feedsRes.nordVpn.hostname || ''})` }));
  } else if (ivpnHit) {
    deduct(36, bt(lang, 'f_vpn_l'), 'anonymity', bt(lang, 'f_vpn_d', { extra: ` (IVPN ${feedsRes.ivpn.hostname || ''})` }));
  } else if (riseupVpnHit) {
    deduct(36, bt(lang, 'f_vpn_l'), 'anonymity', bt(lang, 'f_vpn_d', { extra: ` (Riseup VPN ${feedsRes.riseupVpn.hostname || ''})` }));
  } else if (tailscaleDerpHit) {
    deduct(32, bt(lang, 'f_vpn_l'), 'anonymity', bt(lang, 'f_vpn_d', { extra: ` (Tailscale DERP ${feedsRes.tailscaleDerp.regionName || ''})` }));
  } else if (x4bnetHit) {
    deduct(34, bt(lang, 'f_x4bnet_l'), 'anonymity', bt(lang, 'f_x4bnet_d', { cidr: feedsRes.x4bnetVpn.cidr }));
  } else if (isVpn) {
    deduct(32, bt(lang, 'f_vpn_l'), 'anonymity', bt(lang, 'f_vpn_d', { extra: vpnProvider ? ` (${vpnProvider})` : '' }));
  } else if (isResidentialProxy) {
    deduct(38, bt(lang, 'f_res_proxy_l'), 'anonymity', bt(lang, 'f_res_proxy_d'));
  } else if (openProxyHit) {
    deduct(
      36,
      bt(lang, 'f_openproxy_l', { proto: feedsRes.openProxy.protocol }),
      'anonymity',
      bt(lang, 'f_openproxy_d', { source: feedsRes.openProxy.source, port: feedsRes.openProxy.port || '-' })
    );
  } else if (tunnelEscalated) {
    deduct(28, bt(lang, 'f_tunnel_l'), 'anonymity', `${bt(lang, 'f_tunnel_d')} (${tunnelScore}/100)`);
  } else if (isProxy) {
    deduct(32, bt(lang, 'f_proxy_l'), 'anonymity', bt(lang, 'f_proxy_d'));
  } else if (singleWeakSignalGuard) {
    deduct(12, bt(lang, 'f_weak_proxy_l'), 'anonymity', bt(lang, 'f_weak_proxy_d'));
  } else if (tunnelSuspected) {
    deduct(18, bt(lang, 'f_tunnel_l'), 'anonymity', `${bt(lang, 'f_tunnel_d')} (${tunnelScore}/100)`);
  }

  if (ipType.isDatacenter) {
    deduct(
      ipType.ispStructure.code === 'pure_idc' ? 16 : 12,
      bt(lang, ipType.ispStructure.code === 'pure_idc' ? 'f_dc_pure_l' : 'f_dc_mix_l'),
      'type',
      bt(lang, 'f_dc_d')
    );
  } else if (ipType.isTransit) {
    deduct(12, bt(lang, 'f_transit_l'), 'type', bt(lang, 'f_transit_d'));
  }
  if (ipType.residentialSpoofed) {
    // Avoid over-stacking when residentialSpoofed already drove strict tunnelEscalated (-28)
    deduct(tunnelEscalated ? 8 : 14, bt(lang, 'f_fake_res_l'), 'type', bt(lang, 'f_fake_res_d'));
  }
  if (nativeCheck.status === 'broadcast') {
    deduct(10, bt(lang, 'f_broadcast_l'), 'native', bt(lang, 'f_broadcast_d', { reg: nativeCheck.regCountry, geo: nativeCheck.geoCountry }));
  }
  if (geoConsensus.hasDrift) {
    deduct(6, bt(lang, 'f_drift_l', { pct: geoConsensus.agreementPct }), 'geo', geoConsensus.distinctCountries.join(' vs '));
  }
  if (bgpSecurity.status === 'invalid') {
    deduct(18, bt(lang, 'f_rpki_l'), 'routing', bt(lang, 'f_rpki_d'));
  }

  if (pcRisk !== null && pcRisk >= 66 && !isTor) {
    deduct(16, bt(lang, 'f_pc_high_l', { risk: pcRisk }), 'risk', bt(lang, 'f_pc_high_d'));
  } else if (pcRisk !== null && pcRisk >= 33 && !isTor && !tunnelSuspected) {
    deduct(8, bt(lang, 'f_pc_med_l', { risk: pcRisk }), 'risk', bt(lang, 'f_pc_med_d'));
  }

  // Cap overlapping attack-feed deductions cleanly at -65 so multi-list hits stay well-calibrated
  let attackFeedPenaltyUsed = 0;
  const deductAttackFeed = (amount, label, detail) => {
    const allowed = Math.min(amount, Math.max(0, 65 - attackFeedPenaltyUsed));
    if (allowed <= 0) return;
    attackFeedPenaltyUsed += allowed;
    deduct(allowed, label, 'attack', detail);
  };

  if (feedsRes.spamhausDrop?.listed) {
    deductAttackFeed(45, bt(lang, 'f_drop_l'), bt(lang, 'f_drop_d', { cidr: feedsRes.spamhausDrop.cidr }));
  }
  if (feedsRes.fireholL1?.listed && !feedsRes.spamhausDrop?.listed) {
    deductAttackFeed(32, bt(lang, 'f_firehol_l'), bt(lang, 'f_firehol_d', { cidr: feedsRes.fireholL1.cidr }));
  }
  if (feedsRes.fireholL2?.listed && !feedsRes.spamhausDrop?.listed && !feedsRes.fireholL1?.listed) {
    deductAttackFeed(22, bt(lang, 'f_firehol2_l'), bt(lang, 'f_firehol2_d', { cidr: feedsRes.fireholL2.cidr }));
  }
  if (feedsRes.fireholL3?.listed && !feedsRes.spamhausDrop?.listed && !feedsRes.fireholL1?.listed && !feedsRes.fireholL2?.listed) {
    deductAttackFeed(18, bt(lang, 'f_firehol3_l'), bt(lang, 'f_firehol3_d', { cidr: feedsRes.fireholL3.cidr }));
  }
  if (
    feedsRes.fireholL4?.listed &&
    !feedsRes.spamhausDrop?.listed &&
    !feedsRes.fireholL1?.listed &&
    !feedsRes.fireholL2?.listed &&
    !feedsRes.fireholL3?.listed
  ) {
    deductAttackFeed(14, bt(lang, 'f_firehol4_l'), bt(lang, 'f_firehol4_d', { cidr: feedsRes.fireholL4.cidr }));
  }
  if (feedsRes.fireholWebserver?.listed || feedsRes.fireholWebclient?.listed) {
    const webCidr = feedsRes.fireholWebserver?.cidr || feedsRes.fireholWebclient?.cidr;
    deductAttackFeed(18, bt(lang, 'f_fh_web_l'), bt(lang, 'f_fh_web_d', { cidr: webCidr }));
  }
  if (feedsRes.dshieldTop20?.listed) {
    deductAttackFeed(24, bt(lang, 'f_dshield_l'), bt(lang, 'f_dshield_d', { cidr: feedsRes.dshieldTop20.cidr }));
  }
  if (feedsRes.feodoBotnetC2) {
    deductAttackFeed(40, bt(lang, 'f_feodo_l'), bt(lang, 'f_feodo_d'));
  }
  if (feedsRes.c2Intel?.listed) {
    deductAttackFeed(40, bt(lang, 'f_c2intel_l'), bt(lang, 'f_c2intel_d', { ioc: feedsRes.c2Intel.ioc }));
  }
  if (feedsRes.cybercrimeListed) {
    deductAttackFeed(24, bt(lang, 'f_cybercrime_l'), bt(lang, 'f_cybercrime_d'));
  }
  if (feedsRes.abuseipdbS100Listed && abuseIpdbScore < 50) {
    deductAttackFeed(28, bt(lang, 'f_abuseipdb_comm_l'), bt(lang, 'f_abuseipdb_comm_d'));
  }
  if (feedsRes.romain40kListed) {
    deductAttackFeed(20, bt(lang, 'f_romain40k_l'), bt(lang, 'f_romain40k_d'));
  }
  if (feedsRes.criticalPathCompromisedListed) {
    deductAttackFeed(22, bt(lang, 'f_critpath_l'), bt(lang, 'f_critpath_d'));
  }
  if (feedsRes.blocklistDeActiveAttacker) {
    deductAttackFeed(24, bt(lang, 'f_blde_l'), bt(lang, 'f_blde_d'));
  }
  if (feedsRes.cinsArmyThreatActor) {
    deductAttackFeed(20, bt(lang, 'f_cins_l'), bt(lang, 'f_cins_d'));
  }
  if (feedsRes.emergingThreatsCompromised) {
    deductAttackFeed(22, bt(lang, 'f_et_l'), bt(lang, 'f_et_d'));
  }
  if (feedsRes.threatviewListed) {
    deductAttackFeed(20, bt(lang, 'f_threatview_l'), bt(lang, 'f_threatview_d'));
  }
  if (feedsRes.binaryDefenseListed) {
    deductAttackFeed(18, bt(lang, 'f_bindef_l'), bt(lang, 'f_bindef_d'));
  }
  if (feedsRes.bruteforceBlockerListed) {
    deductAttackFeed(16, bt(lang, 'f_bfb_l'), bt(lang, 'f_bfb_d'));
  }
  if (feedsRes.ipsumListed) {
    deductAttackFeed(16, bt(lang, 'f_ipsum_l'), bt(lang, 'f_ipsum_d'));
  }
  if (feedsRes.greenSnowAttacker) {
    deductAttackFeed(16, bt(lang, 'f_gs_l'), bt(lang, 'f_gs_d'));
  }
  if (sansAttacks > 0 || sansCount > 0) {
    deduct(
      Math.min(22, 10 + Math.floor(Math.log10(sansAttacks + sansCount + 1) * 5)),
      bt(lang, 'f_sans_l'),
      'attack',
      bt(lang, 'f_sans_d', { count: sansCount, attacks: sansAttacks })
    );
  }

  if (subnet?.level === 'high') {
    deduct(14, bt(lang, 'f_cseg_high_l', { n: subnet.pollutedNeighbors }), 'subnet', bt(lang, 'f_cseg_high_d', { cidr: subnet.cidr24 }));
  } else if (subnet?.level === 'medium') {
    deduct(7, bt(lang, 'f_cseg_med_l', { n: subnet.pollutedNeighbors }), 'subnet', bt(lang, 'f_cseg_med_d', { cidr: subnet.cidr24 }));
  }

  const nonTorDnsblHits = dnsblRes.results.filter((r) => r.listed && r.category !== 'tor');
  if (nonTorDnsblHits.length > 0) {
    deduct(
      Math.min(35, nonTorDnsblHits.length * 10),
      bt(lang, 'f_dnsbl_l', { n: nonTorDnsblHits.length }),
      'blacklist',
      nonTorDnsblHits.map((h) => h.name).join(', ')
    );
  }

  if (sfsAppears) {
    const sfsPenalty = sfsConfidence >= 70 ? 18 : sfsConfidence >= 30 ? 12 : 7;
    deduct(sfsPenalty, bt(lang, 'f_sfs_l'), 'abuse', bt(lang, 'f_sfs_d', { freq: sfsFrequency, conf: sfsConfidence.toFixed(1) }));
  } else if (feedsRes.stopforumspam180dListed || feedsRes.stopforumspam30dListed) {
    deduct(14, bt(lang, 'f_sfs30d_l'), 'abuse', bt(lang, 'f_sfs30d_d'));
  }
  if (feedsRes.cleantalk30dListed) {
    deduct(14, bt(lang, 'f_cleantalk_l'), 'abuse', bt(lang, 'f_cleantalk_d'));
  }
  if (feedsRes.botScout30dListed) {
    deduct(12, bt(lang, 'f_botscout_l'), 'abuse', bt(lang, 'f_botscout_d'));
  }
  if (feedsRes.fireholAbusers30d?.listed && !sfsAppears && !feedsRes.stopforumspam30dListed && !feedsRes.cleantalk30dListed) {
    deduct(14, bt(lang, 'f_fh_abusers_l'), 'abuse', bt(lang, 'f_fh_abusers_d', { cidr: feedsRes.fireholAbusers30d.cidr }));
  }

  if (cves.length > 0) {
    deduct(Math.min(15, 5 + cves.length * 2), bt(lang, 'f_cve_l', { n: cves.length }), 'vulnerability', bt(lang, 'f_cve_d'));
  } else if (riskyPorts.length >= 2) {
    deduct(6, bt(lang, 'f_ports_l', { n: riskyPorts.length }), 'vulnerability', riskyPorts.map((p) => `${p.port}/${p.service}`).join(', '));
  }

  if (abuseIpdbScore >= 50) deduct(22, `AbuseIPDB (${abuseIpdbScore}%)`, 'abuse', `Reports: ${abuseIpdb.totalReports}`);
  else if (abuseIpdbScore >= 15) deduct(10, `AbuseIPDB (${abuseIpdbScore}%)`, 'abuse', `Reports: ${abuseIpdb.totalReports}`);
  if (vtMalicious >= 2) deduct(22, `VirusTotal (${vtMalicious})`, 'attack', `Malicious: ${vtMalicious}`);
  else if (vtMalicious === 1) deduct(10, 'VirusTotal (1)', 'attack', 'Malicious: 1');
  if (typeof ipqs?.fraud_score === 'number' && ipqs.fraud_score >= 75) deduct(18, `IPQS (${ipqs.fraud_score}/100)`, 'risk', 'High IPQS fraud score');

  purityScore = Math.max(0, Math.min(100, Math.round(purityScore)));
  const riskScore = 100 - purityScore;

  if (factors.length === 0) {
    factors.push({ label: bt(lang, 'f_clean_l'), impact: 0, category: 'clean', detail: bt(lang, 'f_clean_d') });
  }

  let purityGrade = '极佳 · 原生纯净';
  let purityLevel = 'excellent';
  if (purityScore < 30) {
    purityGrade = '极差 · 高危污染';
    purityLevel = 'critical';
  } else if (purityScore < 55) {
    purityGrade = '较差 · 明显风险';
    purityLevel = 'poor';
  } else if (purityScore < 75) {
    purityGrade = '中等 · 轻度风险';
    purityLevel = 'fair';
  } else if (purityScore < 90) {
    purityGrade = '良好 · 较为纯净';
    purityLevel = 'good';
  }

  const geoObj = {
    country,
    countryCode,
    continent,
    continentCode,
    region,
    city,
    zip: ipApi?.zip || ipSb?.postal_code || freeIp?.zipCode || proxyCheck?.postcode || null,
    lat,
    lon,
    timezone,
    utcOffset,
    flagEmoji: countryCodeToFlag(countryCode),
  };

  const networkObj = {
    asn,
    asName: ipApi?.asname || ipSb?.asn_organization || proxyCheck?.organisation || null,
    isp,
    org,
    prefix,
    ptr,
    fcrdnsVerified: Boolean(rdnsRes?.fcrdnsVerified),
    fcrdnsIps: rdnsRes?.fcrdnsIps || [],
    sharedDevices: proxyCheck?.devices || null,
    asnTopology,
  };

  const purityObj = { score: purityScore, riskScore, grade: purityGrade, level: purityLevel, factors };

  const { _flags: _unusedFlags, ...anonymityObj } = anonEval;

  const abuseObj = {
    isAbuser,
    isAttackSource,
    isCompromised,
    stopForumSpam: sfs
      ? { appears: sfsAppears, frequency: sfsFrequency, confidence: sfsConfidence, lastSeen: sfs.lastseen || null }
      : null,
    sansIsc: sans
      ? { count: sansCount, attacks: sansAttacks, firstSeen: sans.mindate || null, lastSeen: sans.maxdate || null, maxRisk: sans.maxrisk ?? null, comment: sans.comment || null }
      : null,
    shodan: shodan
      ? { indexed: Boolean(shodan.indexed), ports: openPorts, riskyPortsCount: riskyPorts.length, cves, cpes: shodan.cpes || [], hostnames: shodan.hostnames || [], tags: shodanTags }
      : null,
    threatFeeds: feedsRes,
    abuseIpdb: abuseIpdb
      ? { confidenceScore: abuseIpdbScore, totalReports: abuseIpdb.totalReports || 0, numDistinctUsers: abuseIpdb.numDistinctUsers || 0, lastReportedAt: abuseIpdb.lastReportedAt || null, usageType: abuseIpdb.usageType || null, isWhitelisted: Boolean(abuseIpdb.isWhitelisted) }
      : null,
    ipqs: ipqs
      ? { fraudScore: ipqs.fraud_score ?? null, recentAbuse: Boolean(ipqs.recent_abuse), botStatus: Boolean(ipqs.bot_status), proxy: Boolean(ipqs.proxy), vpn: Boolean(ipqs.vpn), tor: Boolean(ipqs.tor), connectionType: ipqs.connection_type || null }
      : null,
    virusTotal: vt || null,
    attackEvidence,
    abuseEvidence,
  };

  const localizedSubnet = subnet?.supported
    ? {
        ...subnet,
        label:
          subnet.level === 'critical'
            ? bt(lang, 'sub_crit_l', { drop: feedsRes.spamhausDrop?.cidr || '' })
            : subnet.level === 'high'
              ? bt(lang, 'sub_high_l', { n: subnet.pollutedNeighbors })
              : subnet.level === 'medium'
                ? bt(lang, 'sub_med_l', { n: subnet.pollutedNeighbors })
                : subnet.level === 'low'
                  ? bt(lang, 'sub_low_l', { n: subnet.pollutedNeighbors })
                  : bt(lang, 'sub_clean_l'),
        detail:
          subnet.level === 'critical'
            ? bt(lang, 'sub_crit_d', { n: subnet.pollutedNeighbors })
            : subnet.level === 'high'
              ? bt(lang, 'sub_high_d', { cidr: subnet.cidr24, atk: subnet.attackNeighbors, tor: subnet.torNeighbors })
              : subnet.level === 'medium'
                ? bt(lang, 'sub_med_d', { cidr: subnet.cidr24, atk: subnet.attackNeighbors, tor: subnet.torNeighbors })
                : subnet.level === 'low'
                  ? bt(lang, 'sub_low_d', { cidr: subnet.cidr24 })
                  : bt(lang, 'sub_clean_d', { cidr: subnet.cidr24 }),
      }
    : subnet;

  const scenarios = buildScenarioMatrix({
    lang,
    geo: geoObj,
    geoConsensus,
    ipType,
    nativeCheck,
    purity: purityObj,
    anonymity: anonymityObj,
    abuse: abuseObj,
    dnsbl: dnsblRes,
    network: networkObj,
    subnet: localizedSubnet,
  });

  const recommendations = buildRecommendations({
    lang,
    nativeCheck,
    anonymity: anonymityObj,
    abuse: abuseObj,
    dnsbl: dnsblRes,
    geoConsensus,
    bgpSecurity,
    subnet: localizedSubnet,
    network: networkObj,
  });

  const sources = [
    { id: 'ip-api', name: 'IP-API Geo/Proxy', ok: ipApiRes.ok, latencyMs: ipApiRes.latencyMs, error: ipApiRes.error },
    { id: 'ip-sb', name: 'IP.SB GeoIP', ok: ipSbRes.ok, latencyMs: ipSbRes.latencyMs, error: ipSbRes.error },
    { id: 'geojs', name: 'GeoJS', ok: geoJsRes.ok, latencyMs: geoJsRes.latencyMs, error: geoJsRes.error },
    { id: 'ipquery', name: 'IPQuery Risk/Geo', ok: ipQueryRes.ok, latencyMs: ipQueryRes.latencyMs, error: ipQueryRes.error },
    { id: 'shodan', name: 'Shodan InternetDB', ok: shodanRes.ok, latencyMs: shodanRes.latencyMs, error: shodanRes.error, skipped: shodanRes.skipped },
    { id: 'stopforumspam', name: 'StopForumSpam', ok: sfsRes.ok, latencyMs: sfsRes.latencyMs, error: sfsRes.error },
    { id: 'ripe-net', name: 'RIPEstat BGP', ok: ripeNetRes.ok, latencyMs: ripeNetRes.latencyMs, error: ripeNetRes.error },
    { id: 'ripe-rpki', name: 'RIPEstat RPKI ROA', ok: rpkiRes.ok, latencyMs: rpkiRes.latencyMs, error: rpkiRes.error, skipped: rpkiRes.skipped },
    { id: 'peeringdb', name: 'PeeringDB ASN Type', ok: Boolean(peeringRes?.ok), latencyMs: peeringRes?.latencyMs || 0, error: peeringRes?.error || null, skipped: peeringRes?.skipped },
    { id: 'ripe-whois', name: 'RIPEstat / ARIN RDAP', ok: ripeWhoisRes.ok, latencyMs: ripeWhoisRes.latencyMs, error: ripeWhoisRes.error },
    {
      id: 'doh-dnsbl',
      name: lang === 'en' ? `DoH DNSBL (${dnsblRes.totalChecked})` : lang === 'ja' ? `DoH DNSBL (${dnsblRes.totalChecked}件)` : `DoH DNSBL (${dnsblRes.totalChecked}源)`,
      ok: true,
      latencyMs: Math.max(0, ...dnsblRes.results.map((r) => r.latencyMs || 0)),
      error: null,
    },
    {
      id: 'dnswl',
      name: 'DNSWL.org Whitelist',
      ok: dnswlRes?.status !== 'query_error' && dnswlRes?.status !== 'timeout',
      latencyMs: dnswlRes?.latencyMs || 0,
      error: dnswlRes?.status === 'query_error' || dnswlRes?.status === 'timeout' ? dnswlRes.reason : null,
      skipped: dnswlRes?.status === 'skipped',
    },
    {
      id: 'mailspike-wl',
      name: 'Mailspike Whitelist',
      ok: mailspikeWlRes?.status !== 'query_error' && mailspikeWlRes?.status !== 'timeout',
      latencyMs: mailspikeWlRes?.latencyMs || 0,
      error: mailspikeWlRes?.status === 'query_error' || mailspikeWlRes?.status === 'timeout' ? mailspikeWlRes.reason : null,
      skipped: mailspikeWlRes?.status === 'skipped',
    },
    {
      id: 'feeds',
      name:
        lang === 'en'
          ? '49 Blacklist/Cloud + 18 Whitelist DBs'
          : lang === 'ja'
            ? '49黒・クラウド + 18公式白 DB'
            : lang === 'zh-TW'
              ? '49 黑名單·雲段 + 18 官方白名單庫'
              : '49 黑名单·云段 + 18 官方白名单库',
      ok: true,
      latencyMs: 0,
      error: null,
    },
  ];

  if (!topoRes?.skipped) sources.push({ id: 'ripe-topology', name: 'RIPEstat ASN Topology', ok: Boolean(topoRes?.ok), latencyMs: topoRes?.latencyMs || 0, error: topoRes?.error || null });

  if (!ipLocRes.skipped) sources.push({ id: 'iploc', name: 'IPLocation', ok: ipLocRes.ok, latencyMs: ipLocRes.latencyMs, error: ipLocRes.error });

  if (!freeIpRes.skipped) sources.push({ id: 'freeipapi', name: 'FreeIPAPI Proxy/Geo', ok: freeIpRes.ok, latencyMs: freeIpRes.latencyMs, error: freeIpRes.error });
  if (!proxyCheckRes.skipped) sources.push({ id: 'proxycheck', name: 'ProxyCheck.io', ok: proxyCheckRes.ok, latencyMs: proxyCheckRes.latencyMs, error: proxyCheckRes.error });
  if (!sansRes.skipped) sources.push({ id: 'sans-isc', name: 'SANS ISC DShield', ok: sansRes.ok, latencyMs: sansRes.latencyMs, error: sansRes.error });
  if (!abuseIpdbRes.skipped) sources.push({ id: 'abuseipdb', name: 'AbuseIPDB (Pro)', ok: abuseIpdbRes.ok, latencyMs: abuseIpdbRes.latencyMs, error: abuseIpdbRes.error });
  if (!ipqsRes.skipped) sources.push({ id: 'ipqs', name: 'IPQualityScore (Pro)', ok: ipqsRes.ok, latencyMs: ipqsRes.latencyMs, error: ipqsRes.error });
  if (!vtRes.skipped) sources.push({ id: 'virustotal', name: 'VirusTotal (Pro)', ok: vtRes.ok, latencyMs: vtRes.latencyMs, error: vtRes.error });

  const report = {
    ip,
    version: isIPv6(ip) ? 'IPv6' : 'IPv4',
    isSpecial: false,
    resolvedFrom,
    allResolvedIps,
    analyzedAt: new Date().toISOString(),
    totalDurationMs: Date.now() - startedAt,
    cached: false,

    geo: geoObj,
    geoConsensus,
    network: networkObj,
    bgpSecurity,
    rdap: rdap || null,
    ipType,
    nativeCheck,
    purity: purityObj,
    anonymity: anonymityObj,
    abuse: abuseObj,
    whitelist: whitelistObj,
    subnetContamination: localizedSubnet,
    scenarios,
    recommendations,
    dnsbl: dnsblRes,
    sources,
  };

  reportCache.set(cacheKey, { ts: Date.now(), report });
  if (reportCache.size > 200) {
    const oldestKey = reportCache.keys().next().value;
    reportCache.delete(oldestKey);
  }

  return report;
}

function buildSpecialIpReport(ip, specialLabel, resolvedFrom, allResolvedIps) {
  return {
    ip,
    version: isIPv6(ip) ? 'IPv6' : 'IPv4',
    isSpecial: true,
    specialLabel,
    resolvedFrom,
    allResolvedIps,
    analyzedAt: new Date().toISOString(),
    totalDurationMs: 1,
    cached: false,
    geo: { country: 'Private / Reserved', countryCode: null, continent: '', continentCode: '', region: '', city: specialLabel, zip: null, lat: null, lon: null, timezone: null, utcOffset: null, flagEmoji: '🏠' },
    geoConsensus: { consensusCode: null, agreementPct: 100, hasDrift: false, distinctCountries: [], totalSources: 0, entries: [], summary: 'Private IP' },
    network: { asn: null, asName: null, isp: 'Private Network', org: specialLabel, prefix: null, ptr: null, fcrdnsVerified: false, fcrdnsIps: [], sharedDevices: null, asnTopology: null },
    bgpSecurity: { status: 'unknown', label: 'Non-public BGP', prefix: null, origin: null, roaCount: 0 },
    rdap: null,
    ipType: {
      code: 'bogon',
      subType: 'bogon',
      label: '内网 / 保留地址 (Bogon)',
      usage: specialLabel,
      confidence: 100,
      vendor: null,
      isIcloudRelay: false,
      isPublicDns: false,
      isCdn: false,
      isPlatform: false,
      isIspInfra: false,
      isDatacenter: false,
      isResidential: false,
      isMobile: false,
      isAnycast: false,
      ispStructure: { code: 'bogon', label: 'Local / Reserved', asnLayer: '-', orgLayer: specialLabel, detail: specialLabel },
      signals: [specialLabel],
    },
    nativeCheck: { status: 'unknown', label: 'Non-public IP', isNative: null, regCountry: null, geoCountry: null, rir: null, detail: 'Private address' },
    purity: { score: 100, riskScore: 0, grade: 'Reserved', level: 'special', factors: [{ label: specialLabel, impact: 0, category: 'clean', detail: specialLabel }] },
    anonymity: { isProxy: false, isVpn: false, isTor: false, isResidentialProxy: false, tunnelSuspected: false, tunnelEscalated: false, singleWeakSignalGuard: false, proxyRiskLevel: 'low', tunnelScore: 0, confidence: 0, isDatacenter: false, isAnonymous: false, vpnProvider: null, proxyType: 'None', proxyCheckRisk: null, evidence: [] },
    abuse: {
      isAbuser: false,
      isAttackSource: false,
      isCompromised: false,
      stopForumSpam: null,
      sansIsc: null,
      shodan: null,
      threatFeeds: { torExitListed: false, blocklistDeActiveAttacker: false, cinsArmyThreatActor: false, emergingThreatsCompromised: false, ipsumListed: false, greenSnowAttacker: false, feodoBotnetC2: false, spamhausDrop: { listed: false }, fireholL1: { listed: false }, fireholL2: { listed: false }, x4bnetVpn: { listed: false }, x4bnetDc: { listed: false }, ipcatDc: { listed: false }, mullvadVpn: { listed: false }, openProxy: { listed: false } },
      abuseIpdb: null,
      ipqs: null,
      virusTotal: null,
      attackEvidence: [],
      abuseEvidence: [],
    },
    whitelist: { isWhitelisted: false, matchCount: 0, trustLevel: 'none', primaryLabel: null, dnswl: null, mailspikeWl: null, matches: [] },
    subnetContamination: { supported: false, cidr24: null, pollutedNeighbors: 0, torNeighbors: 0, attackNeighbors: 0, sampleNeighbors: [], level: 'clean', label: 'Private IP', detail: specialLabel },
    scenarios: [],
    recommendations: [{ severity: 'info', title: specialLabel, detail: specialLabel }],
    dnsbl: {
      supported: false,
      totalChecked: 0,
      listedCount: 0,
      suspiciousCount: 0,
      attributeCount: 0,
      unknownCount: 0,
      errorCount: 0,
      timeoutCount: 0,
      results: [],
    },
    sources: [],
  };
}

function formatOffset(seconds) {
  const sign = seconds >= 0 ? '+' : '-';
  const abs = Math.abs(seconds);
  const h = String(Math.floor(abs / 3600)).padStart(2, '0');
  const m = String(Math.floor((abs % 3600) / 60)).padStart(2, '0');
  return `UTC${sign}${h}:${m}`;
}

function countryCodeToFlag(code) {
  if (!code || code.length !== 2) return '🌐';
  const upper = code.toUpperCase();
  return String.fromCodePoint(...[...upper].map((c) => 0x1f1e6 - 65 + c.charCodeAt(0)));
}
