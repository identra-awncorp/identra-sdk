// A demo-like world over REAL HTTP on 127.0.0.1: a tiny node:http server mounting the sdk-server
// issuer at the paths of vc-api.md section 4 (each route is "parse HTTP -> call the SDK -> write
// HTTP"), plus the trust list and the status lists of the same server, all signed with the test
// PKI. Wallets reach it through createMappedFetch from the canonical origin.
import http from 'node:http';
import { readFileSync } from 'node:fs';
import {
  base64Decode, base64Encode, base64UrlEncode, createCertificateChainValidator, createCertNetDidResolver, createCertNetTrustRegistry, createMappedFetch, createSignedTrustListRegistry,
  createStatusListChecker, VCT, type Clock,
  type CertificateChainValidator, type TrustRegistry,
  type DiplomaClaims, type EcPublicJwk, type HttpFetch, type Signer, type TrustListContent,
} from '@identra/sdk-core';
import { createWebCryptoSigner, generateWebCryptoKeyPair, webCryptoHasher, webCryptoRandom, webCryptoVerifier } from '@identra/sdk-core/webcrypto';
import {
  createCredentialIssuer, createMemoryStateStore, createPresentationVerifier, type PresentationVerifier, type Scenario, createMemoryStatusListStorage, createStatusListService, createTrustListService, generateIssuerKeys,
  type CredentialHandlers, type CredentialIssuer, type HttpResponse, type IssuedEvent, type IssuerKeyStore, type ProtocolStateStore,
} from '@identra/sdk-server';
import { createCredentialVault, createInMemoryCredentialRepository, createInMemorySecretStorage, createSoftwareKeyStore, createWallet, type CredentialRow, type WalletConfig, type WalletKeyStore } from '@identra/sdk-app';

export const ORIGIN = 'https://api-identra.awncorp.vn';
export const ISSUERS = `${ORIGIN}/issuers`;
export const ISS = `${ISSUERS}/truong-mau`;
export const TRUST_URL = `${ORIGIN}/trust-list`;
/** Every certificate of the test PKI is valid at this instant. */
export const NOW = new Date('2026-06-01T00:00:00Z');
export const DIPLOMA: DiplomaClaims = {
  ho_ten: 'Nguyễn Văn A', ngay_sinh: '2001-02-03', ma_sinh_vien: 'SV123456', nganh: 'Khoa học máy tính',
  hang_tot_nghiep: 'Giỏi', nam_tot_nghiep: '2024', so_hieu_bang: 'B-0001',
};

const PKI = new URL('../../../../.pki/test/', import.meta.url);
const pem = (path: string) => readFileSync(new URL(path, PKI), 'utf8');
const der = (path: string) => base64Decode(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END/.exec(pem(path))![1]!.replace(/\s+/g, ''));
export const rootDer = () => der('ca/root/ca.cert.pem');
const fingerprint = async (d: Uint8Array) => base64UrlEncode(await webCryptoHasher.sha256(d));
/** Signer of a test PKI leaf with its CA, e.g. leafSigner('vc') or leafSigner('evil-vc', 'evil-issuing'). */
export const leafSigner = (name: string, ca = 'issuing') =>
  createWebCryptoSigner({ privateKey: pem(`leaf/${name}.key.pem`), x5c: [base64Encode(der(`leaf/${name}.cert.pem`)), base64Encode(der(`ca/${ca}/ca.cert.pem`))] });

export function fakeClock(start = NOW) {
  let t = start.getTime();
  return { now: () => new Date(t), advance: (seconds: number) => void (t += seconds * 1000) };
}

/** Bytes the test fetch has read from response bodies, for tests that prove a cap stops the read early. */
export const fetchStats = { bytesRead: 0 };

/**
 * The test's HttpFetch on Node, written as the HttpFetch contract asks of an app: never follows a
 * redirect; timeoutMs aborts the request, the body read included; the body is streamed and the read
 * stops (and the connection is dropped) as soon as it passes maxBytes.
 */
export const nodeHttpFetch: HttpFetch = async (url, init) => {
  const max = init?.maxBytes ?? 262_144;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), init?.timeoutMs ?? 10_000);
  try {
    const r = await fetch(url, {
      method: init?.method ?? 'GET', redirect: 'manual', signal: controller.signal,
      ...(init?.headers ? { headers: init.headers } : {}), ...(init?.body !== undefined ? { body: init.body } : {}),
    });
    // A declared size over the cap is refused without reading the body (the caller sees Content-Length too).
    if (Number(r.headers.get('content-length') ?? 0) > max) {
      controller.abort();
      return { status: r.status, headers: r.headers, text: () => Promise.reject(new Error('response too large')) };
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    const reader = r.body?.getReader();
    for (;;) {
      const next = reader ? await reader.read() : { done: true as const, value: undefined };
      if (next.done) break;
      total += next.value.length;
      fetchStats.bytesRead += next.value.length;
      if (total > max) {
        controller.abort();
        throw new Error('response too large');
      }
      chunks.push(next.value);
    }
    const text = new TextDecoder().decode(Buffer.concat(chunks));
    return { status: r.status, headers: r.headers, text: async () => text };
  } finally {
    clearTimeout(timer);
  }
};

export const UNG_TUYEN: Scenario = {
  vct: VCT.diploma,
  claimSets: [['ho_ten', 'nganh', 'hang_tot_nghiep', 'nam_tot_nghiep'], ['ho_ten', 'nganh']],
  purpose: { vi: 'Ứng tuyển vị trí kỹ sư phần mềm', en: 'Job application: software engineer' },
};

export interface Request { method: string; path: string; headers: Record<string, string | undefined>; body: string }
export type Handler = (req: Request) => Promise<HttpResponse>;

/** Calls the handler of "METHOD /path" in `routes` (a trailing * matches one segment); 404 when there is none, 500 when it throws. */
export async function dispatch(routes: Map<string, Handler>, req: Request): Promise<HttpResponse> {
  const key = `${req.method} ${req.path}`;
  const handler = routes.get(key) ?? routes.get(key.replace(/\/[^/]+$/, '/*'));
  if (!handler) return { status: 404, headers: {}, body: '' };
  return handler(req).catch(() => ({ status: 500, headers: {}, body: '{"error":"server_error"}' }));
}

/** One listener per test file, serving `routes`. */
export async function startListener(port: number) {
  const routes = new Map<string, Handler>();
  const requests: string[] = [];
  const log: { path: string; contentType: string | undefined; body: string; status: number; responseType: string | undefined }[] = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.setEncoding('utf8').on('data', (c: string) => (body += c)).on('end', async () => {
      const path = (req.url ?? '/').split('?')[0]!;
      requests.push(`${req.method} ${path}`);
      const r = await dispatch(routes, { method: req.method!, path, headers: req.headers as Record<string, string | undefined>, body });
      log.push({ path, contentType: req.headers['content-type'], body, status: r.status, responseType: r.headers['Content-Type'] });
      res.writeHead(r.status, { 'Content-Length': String(Buffer.byteLength(r.body)), ...r.headers }).end(r.body);
    });
  });
  await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', resolve));
  return {
    routes, requests, log,
    localOrigin: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

const IN_PROCESS = 'http://in-process.invalid';
/** The same routes without a socket, for a fetch that calls them in-process. */
export function inProcessListener(): Listener {
  return { routes: new Map(), requests: [], log: [], localOrigin: IN_PROCESS, close: async () => {} };
}

/** An HttpFetch for the canonical origin that calls `listener`'s routes directly (no socket). */
export function inProcessFetch(listener: Listener) {
  return async (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => {
    if (!url.startsWith(`${ORIGIN}/`)) throw new Error(`host unreachable: ${url}`);
    const headers = Object.fromEntries(Object.entries(init?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
    const path = url.slice(ORIGIN.length).split('?')[0]!;
    listener.requests.push(`${init?.method ?? 'GET'} ${path}`);
    const r = await dispatch(listener.routes, { method: init?.method ?? 'GET', path, headers, body: init?.body ?? '' });
    const rh = Object.fromEntries(Object.entries(r.headers).map(([k, v]) => [k.toLowerCase(), v]));
    return { status: r.status, headers: { get: (n: string) => rh[n.toLowerCase()] ?? null }, text: async () => r.body };
  };
}

/** A session of scenario `ung-tuyen`; throws on a refusal. */
export async function newSession(verifier: PresentationVerifier) {
  const r = await verifier.createSession({ scenario: 'ung-tuyen' });
  if (!r.ok) throw new Error(`createSession refused: ${r.reason}`);
  return r.session;
}

/** The verifier routes of vc-api.md section 6. */
export function mountVerifier(routes: Map<string, Handler>, verifier: PresentationVerifier) {
  // One verifier here; a server hosting several would try each and answer 404 / 400 when all say null.
  routes.set('GET /oid4vp/request/*', async (req) => (await verifier.requestObject(req.path.split('/').pop()!)) ?? { status: 404, headers: {}, body: '' });
  routes.set('POST /oid4vp/response/*', async (req) => {
    const handled = await verifier.handleResponse(req.path.split('/').pop()!, req);
    return handled?.response ?? { status: 400, headers: { 'Content-Type': 'application/json' }, body: '{"error":"invalid_request"}' };
  });
}
export type Listener = Awaited<ReturnType<typeof startListener>>;

/** The controller of vc-api.md section 4: HTTP in, SDK call, HTTP out. */
export function mountIssuer(routes: Map<string, Handler>, name: string, issuer: CredentialIssuer) {
  routes.set(`GET /.well-known/openid-credential-issuer/issuers/${name}`, async () => issuer.metadata());
  routes.set(`GET /.well-known/oauth-authorization-server/issuers/${name}`, async () => issuer.authorizationServerMetadata());
  routes.set(`GET /issuers/${name}/jwks`, async () => issuer.jwks());
  routes.set(`GET /issuers/${name}/offers/*`, (req) => issuer.offer(req.path.split('/').pop()!));
  routes.set(`POST /issuers/${name}/token`, (req) => issuer.token(req));
  routes.set(`POST /issuers/${name}/nonce`, () => issuer.nonce());
  routes.set(`POST /issuers/${name}/credential`, (req) => issuer.credential(req));
}

export const DID = 'did:certnet:local:truongdid0001';
export const DID_ISS = `${ISSUERS}/truong-did`;
/** A P-256 DID signer generated at run time: `kid` `<did>#key-1`, no x5c. */
export async function newDidSigner(did = DID): Promise<Signer> {
  return Object.assign(await createWebCryptoSigner(await generateWebCryptoKeyPair()), { kid: `${did}#key-1` });
}

/**
 * A FAKE CertNet gateway (no gateway exists here): the two read routes of contract 0.2.0
 * (3-openapi-0.2.0.yaml), `GET /v1/dids/{did}` -> DidResolutionResult and `GET /v1/trust-registry/issuers/{did}`
 * -> TrustLookupResult, as an injected HttpFetch. `down` answers 503 to every request, `tirDown` to the
 * trust registry only; `recognition` and `displayName` script the TIR answer.
 */
export function fakeGateway(base = 'https://gateway.certnet.test') {
  const keys = new Map<string, { kid: string; jwk: object }>();
  const state = { down: false, tirDown: false, recognition: 'recognized', displayName: 'Trường DID Mẫu (TEST)' as unknown, calls: [] as string[] };
  const answer = (status: number, body: unknown) => ({ status, headers: { get: () => null }, text: async () => JSON.stringify(body) });
  const fetch: HttpFetch = async (url) => {
    state.calls.push(url);
    if (state.down) return answer(503, { error: 'unavailable' });
    const u = new URL(url);
    if (u.origin !== base) throw new Error('host unreachable');
    const did = decodeURIComponent(u.pathname.split('/').pop()!);
    const key = keys.get(did);
    if (u.pathname.startsWith('/v1/dids/')) {
      if (!key) return answer(404, { error: 'not found' });
      return answer(200, {
        did,
        document: {
          '@context': ['https://www.w3.org/ns/did/v1'], id: did,
          verificationMethod: [{ id: key.kid, type: 'JsonWebKey2020', controller: did, publicKeyJwk: key.jwk }],
          authentication: [key.kid], assertionMethod: [key.kid],
        },
        metadata: { deactivated: false },
        chain: { blockHeight: 12 },
      });
    }
    if (u.pathname.startsWith('/v1/trust-registry/issuers/')) {
      if (state.tirDown) return answer(503, { error: 'unavailable' });
      if (!key) return answer(404, { error: 'not found' });
      return answer(200, { issuerDid: did, displayName: state.displayName, recognition: state.recognition, scopes: ['education'], vcTypes: [VCT.diploma], validFrom: null, validUntil: null, chain: { blockHeight: 12 } });
    }
    return answer(404, { error: 'not found' });
  };
  return {
    base, fetch, state,
    register(signer: Signer) {
      keys.set(signer.kid!.split('#')[0]!, { kid: signer.kid!, jwk: signer.publicJwk });
    },
    /** What the app builds from the gateway URL and network: a resolver and a trust registry over the gateway. */
    dpki(clock: Clock) {
      return {
        resolver: createCertNetDidResolver({ gatewayUrl: base, network: 'local', fetch, clock }),
        trustRegistry: createCertNetTrustRegistry({ gatewayUrl: base, network: 'local', fetch }),
      };
    },
  };
}

/** IssuerKeyStore over the test PKI: truong-mau `vc` and `status`, and the trust-list signer; truong-did a DID issuer when `didSigner` is given. */
function testKeyStore(didSigner: Signer | null = null): IssuerKeyStore {
  const signers = { vc: leafSigner('vc'), status: leafSigner('status') };
  return {
    async signer(organisation, purpose) {
      if (organisation !== 'truong-mau' || purpose === 'request') throw new Error('no such key in the test key store');
      return signers[purpose];
    },
    didSigner: async (organisation) => (organisation === 'truong-did' ? didSigner : null),
    trustListSigner: () => createWebCryptoSigner({ privateKey: pem('leaf/trust-list.key.pem'), x5c: [base64Encode(der('leaf/trust-list.cert.pem'))] }),
    trustedRoots: () => [rootDer()],
  };
}

async function trustContent(): Promise<TrustListContent & { verifiers: NonNullable<TrustListContent['verifiers']> }> {
  return {
    issuers: [{
      ma_to_chuc: 'VATVN-0100000001', ten: 'Trường Mẫu (TEST)',
      chung_thu: [{ sha256: await fingerprint(der('leaf/vc.cert.pem')), muc_dich: 'vc' }, { sha256: await fingerprint(der('leaf/status.cert.pem')), muc_dich: 'status' }],
      vct: [VCT.diploma], validFrom: '2026-01-01T00:00:00Z', validUntil: '2029-01-01T00:00:00Z',
    }],
    verifiers: [{ ma_to_chuc: 'VATVN-0100000005', ten: 'Nhà Tuyển Dụng Mẫu (TEST)', chung_thu: [{ sha256: await fingerprint(der('leaf/request.cert.pem')), muc_dich: 'request' }] }],
  };
}

/** WalletKeyStore on WebCrypto (non-extractable keys), to run the wallet on a second crypto backend. */
function webCryptoKeyStore(secrets: Map<string, Signer>): WalletKeyStore {
  return {
    async create() {
      const { privateKey, publicJwk } = await generateWebCryptoKeyPair();
      const keyId = base64UrlEncode(webCryptoRandom.bytes(16));
      secrets.set(keyId, await createWebCryptoSigner({ privateKey, publicJwk }));
      return { keyId, publicJwk };
    },
    async signer(keyId) {
      const s = secrets.get(keyId);
      if (!s) throw new Error('KEY_NOT_FOUND');
      return s;
    },
    async delete(keyId) {
      secrets.delete(keyId);
    },
  };
}

export interface WorldOptions {
  handlers?: Partial<CredentialHandlers>;
  store?: (inner: ProtocolStateStore) => ProtocolStateStore;
  issuerName?: string;
  /** Leave the verifier out of the trust list the world serves. */
  untrustedVerifier?: boolean;
  /**
   * A DID issuer `truong-did` (ADR-0020) instead of truong-mau: DID signer, lists signed with it, a
   * fake gateway knowing its DID. `statusOrigin` serves its lists from another origin than the API's.
   */
  did?: { statusOrigin?: string };
}

/** The issuer, its lists and its routes on `listener`; wallets are made with newWallet. */
export async function createWorld(listener: Listener, o: WorldOptions = {}) {
  listener.routes.clear();
  listener.requests.length = 0;
  const clock = fakeClock();
  const didSigner = o.did ? await newDidSigner() : null;
  const gateway = fakeGateway();
  if (didSigner) gateway.register(didSigner);
  const keyStore = testKeyStore(didSigner);
  const statusOrg = o.did ? 'truong-did' : 'truong-mau';
  const statusOrigin = o.did?.statusOrigin ?? ORIGIN;
  const statusStorage = createMemoryStatusListStorage();
  const statusService = createStatusListService({ issuerUri: (n) => (n === 'truong-did' ? `${statusOrigin}/issuers/${n}` : `${ISSUERS}/${n}`), keyStore, storage: statusStorage, random: webCryptoRandom, clock });
  const trust = { content: await trustContent() as TrustListContent };
  const verifierEntry = trust.content.verifiers![0]!;
  if (o.untrustedVerifier) trust.content = { ...trust.content, verifiers: [] };
  const trustList = createTrustListService({ source: () => trust.content, keyStore, clock });
  const store = (o.store ?? ((s) => s))(createMemoryStateStore(clock));
  const keys = await generateIssuerKeys(webCryptoRandom);
  const issued: IssuedEvent[] = [];
  const name = o.issuerName ?? statusOrg;
  const issuer = createCredentialIssuer({
    issuerUri: `${ISSUERS}/${name}`, display: { vi: 'Trường Mẫu', en: 'Sample University' },
    signer: didSigner ?? (await keyStore.signer('truong-mau', 'vc')), allocateStatus: () => statusService.allocate(statusOrg),
    hasher: webCryptoHasher, verifier: webCryptoVerifier, random: webCryptoRandom, clock, store, keys,
    credentials: {
      'bang-tot-nghiep-v1': {
        resolveClaims: o.handlers?.resolveClaims ?? (async () => ({ ...DIPLOMA })),
        onIssued: o.handlers?.onIssued ?? (async (e) => (issued.push(e), { credentialId: `cred-${issued.length}` })),
      },
    },
  });
  mountIssuer(listener.routes, name, issuer);
  listener.routes.set('GET /trust-list', async () => ({ status: 200, headers: { 'Content-Type': 'application/jwt' }, body: await trustList.token() }));
  listener.routes.set(`GET /issuers/${statusOrg}/status/*`, async (req) => {
    const token = await statusService.token(statusOrg, Number(req.path.split('/').pop()));
    return token ? { status: 200, headers: { 'Content-Type': 'application/statuslist+jwt' }, body: token } : { status: 404, headers: {}, body: '' };
  });

  // The server's own view of the lists: always reloaded (maxAgeSeconds 0), as identra-server verifies.
  const origins = { [ORIGIN]: listener.localOrigin, [statusOrigin]: listener.localOrigin };
  const serverFetch: HttpFetch = listener.localOrigin === IN_PROCESS ? inProcessFetch(listener) : createMappedFetch(nodeHttpFetch, origins);
  const serverValidator = createCertificateChainValidator({ trustedRoots: [rootDer()], verifier: webCryptoVerifier, hasher: webCryptoHasher });
  const serverRegistry = createSignedTrustListRegistry({ url: TRUST_URL, fetch: serverFetch, verifier: webCryptoVerifier, chainValidator: serverValidator, clock, maxAgeSeconds: 0 });

  /** The verifier nha-tuyen-dung-mau with the `request` certificate, mounted at the section 6 paths. */
  async function newVerifier(v: { signer?: Signer; chainValidator?: CertificateChainValidator; trustRegistry?: TrustRegistry; mount?: boolean; dpki?: boolean } = {}) {
    const chainValidator = v.chainValidator ?? serverValidator;
    const trustRegistry = v.trustRegistry ?? serverRegistry;
    const dpki = v.dpki ? gateway.dpki(clock) : undefined;
    const statusChecker = createStatusListChecker({ fetch: serverFetch, verifier: webCryptoVerifier, chainValidator, trustRegistry, clock, maxAgeSeconds: 0, ...(dpki ? { didResolver: dpki.resolver } : {}) });
    const verifier = await createPresentationVerifier({
      apiOrigin: ORIGIN, signer: v.signer ?? (await leafSigner('request')),
      verification: { verifier: webCryptoVerifier, hasher: webCryptoHasher, chainValidator, trustRegistry, statusChecker, supportedVcts: [VCT.diploma], ...(dpki ? { dpki } : {}) },
      random: webCryptoRandom, clock, store: createMemoryStateStore(clock), scenarios: { 'ung-tuyen': UNG_TUYEN },
    });
    if (v.mount !== false) mountVerifier(listener.routes, verifier);
    return verifier;
  }

  function newWallet(
    backend: 'noble' | 'webcrypto' = 'noble',
    fetch: HttpFetch = createMappedFetch(nodeHttpFetch, origins),
    walletClock: { now(): Date } = clock,
    extra: Partial<WalletConfig> = {},
  ) {
    const secrets = new Map<string, unknown>();
    const rows = new Map<string, CredentialRow>();
    const keyStore =
      backend === 'noble'
        ? createSoftwareKeyStore({ secrets: createInMemorySecretStorage(secrets as Map<string, string>), random: webCryptoRandom })
        : webCryptoKeyStore(secrets as Map<string, Signer>);
    const vault = createCredentialVault({ repository: createInMemoryCredentialRepository(rows), secrets: createInMemorySecretStorage(), random: webCryptoRandom, clock: walletClock });
    const wallet = createWallet({
      keyStore,
      vault,
      fetch, random: webCryptoRandom, clock: walletClock, trustedRoots: [rootDer()], trustListUrl: TRUST_URL,
      ...(backend === 'webcrypto' ? { verifier: webCryptoVerifier, hasher: webCryptoHasher } : {}),
      ...extra,
    });
    return { wallet, keyStore, vault, secrets, rows };
  }

  /** Offer -> resolve -> accept into `w`; the credential id. */
  async function issueTo(w: { wallet: ReturnType<typeof createWallet> }) {
    const { offerUri, txCode } = await issuer.createOffer({ subjectRef: 'sv001', configurationId: 'bang-tot-nghiep-v1' });
    const resolved = await w.wallet.offers.resolve(offerUri);
    if (!resolved.ok) throw new Error(`resolve failed: ${resolved.code}`);
    const accepted = await w.wallet.offers.accept(resolved.offer, { txCode });
    if (!accepted.ok) throw new Error(`accept failed: ${accepted.code}`);
    return accepted.credentialId;
  }

  /** A wallet (noble) with the DID path on, over the world's fake gateway. */
  const newDidWallet = (extra: Partial<WalletConfig> = {}) => newWallet('noble', undefined, clock, { dpki: gateway.dpki(clock), ...extra });

  return {
    clock, issuer, keys, store, statusService, statusStorage, issued, trust, verifierEntry, serverFetch, serverRegistry, gateway, didSigner, statusOrg,
    newWallet, newDidWallet, newVerifier, issueTo, offer: () => issuer.createOffer({ subjectRef: 'sv001', configurationId: 'bang-tot-nghiep-v1' }),
  };
}
export type World = Awaited<ReturnType<typeof createWorld>>;
export type { EcPublicJwk };
