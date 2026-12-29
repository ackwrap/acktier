import type { App, ComponentPublicInstance, DefineComponent, VNodeChild } from 'vue';

export type Locale = 'zh' | 'en';
export type Transport = 'udp' | 'tcp' | 'hy2' | 'anytls';
type Awaitable<T> = T | Promise<T>;
type Details = Record<string, unknown>;
type ErrorResult = { error: string };
type ActionResult = void | { ok?: boolean; error?: string; message?: string };

export interface PeerRelayHop {
  peer: string;
  name?: string;
  protocol?: Transport | 'auto';
}

export interface PeerStatus extends Details {
  name: string;
  ipv4?: string;
  ipv6?: string;
  online?: boolean;
  nodePublicKey?: string;
  peerTransport?: Transport | 'auto' | 'first' | 'direct';
  peerRelay?: string;
  peerRelayHops?: PeerRelayHop[];
  pathHops?: Array<{
    from: string;
    fromKey?: string;
    to: string;
    toKey?: string;
    protocol?: string;
    configuredProtocol?: string;
    availableProtocols?: string[];
  }>;
  activePath?: string;
  directBlockReason?: '' | 'dual_ipv4_symmetric_nat' | 'udp_blocked';
  rttMillis?: number;
  lossRate?: number;
  rxBytes?: number;
  txBytes?: number;
}

export interface NatStatus extends Details {
  type?: string;
  mapping?: string;
  filtering?: string;
  publicUdpAddr?: string;
  upnpMappedUdp?: string;
  upnpMappedTcp?: string;
}

export interface PendingJoin {
  nodeKey: string;
  hostname: string;
  requestedAt: string;
}

export interface DecentralizedStatus {
  enabled: boolean;
  isAdmin: boolean;
  networkId: string;
  policyVersion: number;
  pendingApproval: boolean;
  pendingJoins: PendingJoin[];
  relays: string[];
}

export interface P2PInviteResult {
  uri: string;
  joinCode: string;
  networkId: string;
  expiresAt: string;
  autoApprove: boolean;
}

export interface ExitUpstreamStatus {
  enabled: boolean;
  mode: 'random' | 'per-flow' | string;
  sub2proxy: string;
  proxies: string[];
  poolSize: number;
  activeProxy: string;
  activeNodeName: string;
  activePool: string;
  activeGroup: string;
  activeExitIp: string;
  activeCountry: string;
  dnsServers: string[];
  lastRefresh: string;
  lastError: string;
}

export interface ExitUpstreamRequest {
  proxies?: string[];
  sub2proxy?: string;
  mode?: 'random' | 'per-flow' | string;
  dnsServers?: string[];
}

export interface IcmpSimulation { enabled: boolean; minMs: number; maxMs: number }

export interface NodeStatus extends Details {
  icmpSimulation?: IcmpSimulation;
  state: string;
  networkAuthorized: boolean;
  networkMode?: 'center' | 'decentralized';
  decentralized?: DecentralizedStatus;
  exitUpstream?: ExitUpstreamStatus;
  selfName?: string;
  ipv4?: string;
  ipv6?: string;
  selfNodeKey?: string;
  selfNodePublicKey?: string;
  centerNodeKey?: string;
  tunName?: string;
  serverUrl?: string;
  magicDNSSuffix?: string;
  exitNode?: string;
  exitNodePublicKey?: string;
  selfIsExitNode?: boolean;
  exitConflictCleared?: string;
  exitConflictPending?: string;
  allowLanAccess?: boolean;
  blockDirectBypass?: boolean;
  exitNoFallback?: boolean;
  exitBypass?: string[];
  exitBypassDomains?: string[];
  exitBypassDns?: string[];
  revision?: number;
  relayConnected?: boolean;
  centerRelaySignalingOnly?: boolean;
  centerRelayRttMs?: number;
  controlViaRelay?: string;
  controlMapPath?: 'direct' | 'relay' | 'disconnected';
  activeProtocols?: Partial<Record<Transport, string>>;
  transportListenErrors?: Partial<Record<Transport, string>>;
  nat?: NatStatus;
  peers?: PeerStatus[];
}

export interface MeshStatus extends Details {
  routes?: Array<{
    targetName?: string;
    targetIpv4?: string;
    nextHopName?: string;
    mode?: string;
    hopChain?: string[];
    estRttMillis?: number;
  }>;
  peerRelayedFrames?: number;
  peerRelayedBytes?: number;
}

export interface Overview {
  daemonRunning: boolean;
  status?: NodeStatus | ErrorResult | null;
  mesh?: MeshStatus | ErrorResult | null;
}

export interface PingResult {
  targetName: string;
  targetIP: string;
  rttMillis: number;
  via: string;
  endpoint?: string;
}

export interface DnsResult {
  fqdn: string;
  ipv4?: string;
  ipv6?: string;
}

export interface NetCheckResult extends Details {
  relayConnected?: boolean;
  candidates?: Array<{ protocol?: string; proto?: string; address?: string; addr?: string; source?: string }>;
}

export interface JoinOptions {
  serverUrl: string;
  hostname: string;
  authKey: string;
  allowLanAccess: boolean;
}

export interface ClientCapabilities {
  policy?: 'host' | 'trusted-node' | false;
  diagnostics?: boolean;
  configuration?: boolean;
  saveConfig?: boolean;
  advertiseRoutes?: boolean;
  join?: boolean;
  deleteEnrollment?: boolean;
  saveTrust?: boolean;
  trustedPair?: boolean;
  restart?: boolean;
  logs?: boolean;
  setExitNode?: boolean;
  setExitProtection?: boolean;
  setIcmpSimulation?: boolean;
  setPeerTransport?: boolean;
  setPeerRelay?: boolean;
  ping?: boolean;
  netcheck?: boolean;
  dns?: boolean;
  networkChange?: boolean;
  p2p?: boolean;
  exitUpstream?: boolean;
}

export type ConfigValue = string | number | boolean;
export type ConfigValues = Record<string, ConfigValue>;
type Label = { label?: string; labelKey?: string };

export type ConfigField = Label & {
  key: string;
  summary?: boolean;
  capability?: 'advertiseRoutes';
  required?: boolean;
} & (
  | { type?: 'text' | 'url' | 'password'; default?: string; placeholder?: string }
  | { type: 'checkbox'; default?: boolean }
  | { type: 'number'; default?: number | string; min?: number; max?: number }
  | { type: 'select'; default?: string; options: readonly (string | { value: string; label?: string })[] }
);

export interface ConfigGroup extends Label {
  fields: readonly ConfigField[];
}

export interface ClientConfiguration {
  title?: string;
  titleKey?: string;
  source?: string;
  saveAndRestart?: boolean;
  backup?: boolean;
  backupExitProtection?: boolean;
  backupName?: string;
  groups: readonly ConfigGroup[];
  load(): Awaitable<ConfigValues>;
  save?(values: ConfigValues): Awaitable<ActionResult>;
  /** Commit changed settings and listener addresses together when both are edited. */
  saveWithListeners?(values: ConfigValues, listeners: CompleteTransportListeners): Awaitable<ActionResult>;
}

/** Empty string disables a listener; use a host:port address with port 0 for an automatic port. */
export type TransportListeners = Partial<Record<Transport, string>>;
export type CompleteTransportListeners = Record<Transport, string>;

export interface TransportListenerConfiguration {
  defaults?: TransportListeners;
  load(): Awaitable<TransportListeners>;
  save?(values: CompleteTransportListeners): Awaitable<ActionResult>;
}

export const automaticListenAddress: '0.0.0.0:0';
export const transportListenerFields: readonly Readonly<{ protocol: Transport; label: string }>[];
export function transportListenerValues(values?: TransportListeners, defaults?: TransportListeners): CompleteTransportListeners;

export interface AckTierBridge {
  locale?: Locale;
  capabilities?: ClientCapabilities;
  overview(): Awaitable<Overview>;
  ping?(target: string, timeoutMs: number): Awaitable<PingResult | ErrorResult>;
  netcheck?(): Awaitable<NetCheckResult | ErrorResult>;
  dns?(name: string): Awaitable<DnsResult | ErrorResult>;
  networkChange?(): Awaitable<ActionResult>;
  setExitNode?(
    nodeName: string | undefined,
    allowLanAccess: boolean,
    exitBypass?: string[],
    blockDirectBypass?: boolean,
    exitNoFallback?: boolean,
    exitBypassDomains?: string[],
    exitBypassDns?: string[],
  ): Awaitable<ActionResult>;
  setExitProtection?(expectedExit: string, blockDirectBypass: boolean, exitNoFallback: boolean): Awaitable<ActionResult>;
  setIcmpSimulation?(settings: IcmpSimulation): Awaitable<ActionResult>;
  setPeerTransport?(peerKey: string, protocol: Transport | 'auto' | 'direct'): Awaitable<ActionResult>;
  setPeerRelay?(peerKey: string, relayKey: string, hops?: PeerRelayHop[]): Awaitable<ActionResult>;
  up?(options: JoinOptions): Awaitable<ActionResult>;
  /** Forget this node's saved enrollment without contacting its center. */
  deleteEnrollment?(): Awaitable<{ ok: true } | ErrorResult>;
  joinDefaults?(values: ConfigValues | null): { serverUrl?: string; hostname?: string };
  configuration?: ClientConfiguration;
  transportListeners?: TransportListenerConfiguration;
  restart?(): Awaitable<ActionResult>;
  logs?(maxLines: number): Awaitable<{ logs: string } | ErrorResult>;
  saveTrust?(content: string): Awaitable<ActionResult>;
  trustedStatus?(): Awaitable<{ paired?: boolean } & Details>;
  trustedPair?(code: string, serverUrl: string): Awaitable<Exclude<ActionResult, void>>;
  trustedApply?(policyJson: string, validFor: string, serverUrl: string, expectedVersion: string): Awaitable<ActionResult>;
  trustedPrepareMember?(approvalJson: string, serverUrl: string): Awaitable<{ ok: boolean; member?: Details; error?: string }>;
  trustedRenew?(validFor: string, serverUrl: string): Awaitable<ActionResult>;
  trustedRequests?(serverUrl: string): Awaitable<{ items?: Details[]; error?: string }>;
  trustedKeys?(serverUrl: string): Awaitable<{ items?: Details[]; error?: string }>;
  trustedKeyCreate?(label: string, reusable: boolean, ttlHours: number, serverUrl: string): Awaitable<ActionResult>;
  trustedKeyRevoke?(id: string, serverUrl: string): Awaitable<ActionResult>;
  p2pStatus?(): Awaitable<DecentralizedStatus | ErrorResult>;
  p2pInit?(req: { hostname?: string; autoIpv6?: boolean; relays?: string[] }): Awaitable<DecentralizedStatus | ErrorResult>;
  p2pInvite?(req: { ttlSeconds?: number; autoApprove?: boolean }): Awaitable<P2PInviteResult | ErrorResult>;
  p2pJoin?(req: { invite: string; hostname?: string }): Awaitable<DecentralizedStatus | ErrorResult>;
  p2pApprove?(nodeKey: string): Awaitable<DecentralizedStatus | ErrorResult>;
  p2pRevoke?(nodeKey: string): Awaitable<DecentralizedStatus | ErrorResult>;
  p2pRecoveryExport?(req: { passphrase: string }): Awaitable<{ recovery: Details } | ErrorResult>;
  p2pRecoveryImport?(req: {
    recovery: Details;
    passphrase: string;
    hostname?: string;
    autoIpv6?: boolean;
    relays?: string[];
    minVersion?: number;
  }): Awaitable<DecentralizedStatus | ErrorResult>;
    exitUpstreamStatus?(): Awaitable<ExitUpstreamStatus | ErrorResult>;
    exitChoices?(target: string): Awaitable<{enabled:boolean; selected?:string; choices?: {id:string; kind:string; name:string; port?:string; status?:string; tcpVerified?:boolean; udpVerified?:boolean}[]}|ErrorResult>;
    setExitChoice?(target:string,expected:string,id:string): Awaitable<{selected:string}|ErrorResult>;
    exitPublication?(): Awaitable<ExitPublication|ErrorResult>;
    setExitPublication?(config:ExitPublication): Awaitable<ExitPublication|ErrorResult>;
  setExitUpstream?(req: ExitUpstreamRequest): Awaitable<ExitUpstreamStatus | ErrorResult>;
  rotateExitUpstream?(): Awaitable<ExitUpstreamStatus | ErrorResult>;
}

export type Messages = Readonly<Record<string, string | Readonly<Record<string, string>>>>;
export interface ExitPublication {
  enabled:boolean;
  allowDirect:boolean;
  feed?:string;
  custom?:{id:string; name:string; url:string}[];
}
export const messages: Readonly<Record<Locale, Messages>>;

export interface PolicySlotProps {
  bridge: AckTierBridge;
  status: NodeStatus | null;
  locale: Locale;
  messages: Messages;
  refresh(): Promise<void>;
}

export type PolicySlot = (props: PolicySlotProps) => VNodeChild;
export interface AckTierClientProps {
  bridge: AckTierBridge;
}

export const AckTierClient: DefineComponent<AckTierClientProps> &
  (new () => ComponentPublicInstance<AckTierClientProps> & { $slots: { policy?: PolicySlot } });

export function mountAckTierClient(target: Element | string, options: AckTierClientProps & {
  policy?: PolicySlot;
}): App;
