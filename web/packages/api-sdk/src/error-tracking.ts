import { type Interceptor, type StreamResponse } from "@connectrpc/connect";
import {
  BrowserClient,
  type BrowserOptions,
  type Breadcrumb,
  type ErrorEvent,
  type EventHint,
  Scope,
  type SeverityLevel,
  defaultStackParser,
  makeFetchTransport,
} from "@sentry/browser";
import { MemohApiError, parseApiError } from "./errors.js";
import type { ErrorTrackingConfig } from "./gen/memoh/site/v1/site_pb.js";

const REDACTED = "[REDACTED]";
const TRACE_ID_HEX_PATTERN = /^[0-9a-f]{32}$/i;
const ALL_ZERO_TRACE_ID = /^0{32}$/;
const BEARER_PATTERN = /Bearer\s+[^\s"'<>]+/gi;
const QUERY_IN_TEXT_PATTERN = /\?[^\s"'<>#]+/g;

const SENSITIVE_TAG_TERMS = [
  "password",
  "secret",
  "token",
  "cookie",
  "authorization",
  "email",
  "otp",
  "totp",
  "credential",
  "dsn",
  "api_key",
  "private_key",
] as const;

export const MEMOH_VITE_SOURCEMAP_BUILD_OPTIONS = {
  sourcemap: "hidden",
} as const;

export const MEMOH_SENTRY_BUNDLE_DEFINES = {
  __SENTRY_DEBUG__: "false",
  __SENTRY_TRACING__: "false",
} as const;

export type ErrorTrackingInitConfig = Partial<
  Pick<ErrorTrackingConfig, "dsn" | "environment" | "release" | "sampleRate">
>;

export type ErrorTrackerTransportFactory = NonNullable<BrowserOptions["transport"]>;
export type ErrorTrackerTransport = ReturnType<ErrorTrackerTransportFactory>;
export type ErrorTrackerTransportOptions = Parameters<typeof makeFetchTransport>[0];
export type ErrorTrackerBreadcrumb = Breadcrumb;
export type ErrorTrackerSeverityLevel = SeverityLevel;

export interface ScrubErrorEventOptions {
  readonly pathRedactors?: readonly RegExp[];
}

export interface SiteMetaErrorTrackingSource {
  readonly edition?: string | null;
  readonly cellId?: string | null;
  readonly errorTracking?: ErrorTrackingInitConfig | null;
}

export interface ErrorTrackerOptions {
  readonly environment?: string;
  readonly release?: string;
  readonly sampleRate?: number;
  readonly transport?: ErrorTrackerTransport | ErrorTrackerTransportFactory;
  readonly transportOptions?: Partial<ErrorTrackerTransportOptions>;
  readonly pathRedactors?: readonly RegExp[];
  readonly beforeSend?: (event: ErrorEvent, hint: EventHint) => ErrorEvent | PromiseLike<ErrorEvent | null> | null;
}

export interface ErrorTrackerPrincipal {
  readonly actorId: string;
  readonly teamId?: string;
  readonly plane?: string;
}

export interface ErrorExceptionMechanism {
  readonly type?: string;
  readonly handled?: boolean;
}

export interface CaptureErrorContext {
  readonly level?: SeverityLevel;
  readonly tags?: Readonly<Record<string, string | number | boolean>>;
  readonly contexts?: Readonly<Record<string, Record<string, unknown>>>;
  readonly fingerprint?: readonly string[];
  readonly mechanism?: ErrorExceptionMechanism;
  readonly extra?: Readonly<Record<string, unknown>>;
}

export interface GlobalErrorHandlerTarget {
  addEventListener(type: string, listener: (event: unknown) => void): void;
  removeEventListener(type: string, listener: (event: unknown) => void): void;
}

export interface ReactErrorInfo {
  readonly componentStack?: string;
}

export interface ReactRootErrorHandlers {
  onUncaughtError(error: unknown, errorInfo?: ReactErrorInfo): void;
  onCaughtError(error: unknown, errorInfo?: ReactErrorInfo): void;
  onRecoverableError(error: unknown, errorInfo?: ReactErrorInfo): void;
}

export interface ErrorTracker {
  readonly enabled: boolean;
  setPrincipal(principal: ErrorTrackerPrincipal | null): void;
  addBreadcrumb(breadcrumb: ErrorTrackerBreadcrumb): void;
  captureException(error: unknown, context?: CaptureErrorContext): string | undefined;
  installGlobalHandlers(target?: GlobalErrorHandlerTarget): () => void;
  flush(timeoutMs?: number): Promise<boolean>;
  close(timeoutMs?: number): Promise<boolean>;
}

const trackerScopes = new WeakMap<ErrorTracker, Scope>();

export function createErrorTracker(
  config?: ErrorTrackingInitConfig | null,
  options?: ErrorTrackerOptions,
): ErrorTracker {
  const dsn = nonEmpty(config?.dsn);
  if (!dsn) {
    return createNoopErrorTracker();
  }

  const pathRedactors = options?.pathRedactors ? [...options.pathRedactors] : undefined;

  const clientOptions: ConstructorParameters<typeof BrowserClient>[0] = {
    dsn,
    environment: nonEmpty(config?.environment) ?? nonEmpty(options?.environment),
    release: nonEmpty(config?.release) ?? nonEmpty(options?.release),
    sampleRate: resolveSampleRate(config?.sampleRate, options?.sampleRate),
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
      stackFrameVariables: false,
    },
    attachStacktrace: true,
    integrations: [],
    stackParser: defaultStackParser,
    transport: resolveTransportFactory(options?.transport),
    transportOptions: options?.transportOptions,
    beforeSend(event, hint) {
      const scrubbed = scrubErrorEvent(event, { pathRedactors });
      if (!scrubbed) {
        return null;
      }
      return options?.beforeSend ? options.beforeSend(scrubbed, hint) : scrubbed;
    },
  };

  let client: BrowserClient;
  try {
    client = new BrowserClient(clientOptions);
  } catch {
    return createNoopErrorTracker();
  }

  const scope = new Scope();
  scope.setClient(client);
  client.init();

  const tracker: ErrorTracker = {
    enabled: true,

    setPrincipal(principal: ErrorTrackerPrincipal | null): void {
      if (principal === null) {
        scope.setUser(null);
        scope.setTag("tenant.id", undefined);
        scope.setTag("auth.plane", undefined);
        return;
      }

      const actorId = nonEmpty(principal.actorId);
      scope.setUser(actorId ? { id: actorId } : null);
      scope.setTag("tenant.id", nonEmpty(principal.teamId));
      scope.setTag("auth.plane", nonEmpty(principal.plane));
    },

    addBreadcrumb(breadcrumb: ErrorTrackerBreadcrumb): void {
      scope.addBreadcrumb({
        timestamp: Date.now() / 1000,
        ...breadcrumb,
      });
    },

    captureException(error: unknown, context?: CaptureErrorContext): string | undefined {
      return scope.captureException(error, {
        mechanism: context?.mechanism,
        captureContext: (captureScope) => {
          if (context?.level) {
            captureScope.setLevel(context.level);
          }
          if (context?.tags) {
            captureScope.setTags({ ...context.tags });
          }
          if (context?.contexts) {
            for (const [key, value] of Object.entries(context.contexts)) {
              captureScope.setContext(key, value);
            }
          }
          if (context?.fingerprint) {
            captureScope.setFingerprint([...context.fingerprint]);
          }
          if (context?.extra) {
            captureScope.setExtras({ ...context.extra });
          }
          return captureScope;
        },
      });
    },

    installGlobalHandlers(target?: GlobalErrorHandlerTarget): () => void {
      const resolvedTarget = target ?? resolveDefaultEventTarget();
      if (!resolvedTarget) {
        return noop;
      }

      let active = true;

      const onError = (event: unknown): void => {
        const extracted = extractGlobalErrorEvent(event);
        if (extracted === undefined) {
          return;
        }
        tracker.captureException(extracted, {
          mechanism: { type: "onerror", handled: false },
        });
      };

      const onUnhandledRejection = (event: unknown): void => {
        const reason = extractUnhandledRejectionReason(event);
        if (isNonFatalApiError(reason)) {
          return;
        }
        tracker.captureException(reason, {
          mechanism: { type: "onunhandledrejection", handled: false },
        });
      };

      resolvedTarget.addEventListener("error", onError);
      resolvedTarget.addEventListener("unhandledrejection", onUnhandledRejection);

      return () => {
        if (!active) {
          return;
        }
        active = false;
        resolvedTarget.removeEventListener("error", onError);
        resolvedTarget.removeEventListener("unhandledrejection", onUnhandledRejection);
      };
    },

    async flush(timeoutMs?: number): Promise<boolean> {
      return Boolean(await client.flush(timeoutMs));
    },

    async close(timeoutMs?: number): Promise<boolean> {
      return Boolean(await client.close(timeoutMs));
    },
  };

  trackerScopes.set(tracker, scope);
  return tracker;
}

export function initErrorTrackerFromSiteMeta(
  meta: SiteMetaErrorTrackingSource | null | undefined,
  options?: ErrorTrackerOptions,
): ErrorTracker {
  const tracker = createErrorTracker(meta?.errorTracking ?? null, options);
  if (!tracker.enabled) {
    return tracker;
  }

  const scope = trackerScopes.get(tracker);
  if (scope) {
    const edition = nonEmpty(meta?.edition);
    const cellId = nonEmpty(meta?.cellId);
    if (edition) {
      scope.setTag("edition", edition);
    }
    if (cellId) {
      scope.setTag("cell_id", cellId);
    }
  }
  return tracker;
}

export function createErrorTrackingInterceptor(tracker: ErrorTracker): Interceptor {
  return (next) => async (req) => {
    if (!tracker.enabled) {
      return await next(req);
    }

    const procedure = resolveProcedureName(req);

    try {
      const res = await next(req);
      const requestId = nonEmpty(res.header?.get("x-request-id"));
      const traceId = nonEmpty(res.header?.get("x-trace-id"));
      recordRpcBreadcrumb(tracker, procedure, 200, "ok", requestId, traceId, "info");

      if (res.stream) {
        return wrapStreamResponse(res, tracker, procedure);
      }
      return res;
    } catch (err) {
      handleRpcError(tracker, procedure, err);
      throw err;
    }
  };
}

export function createReactRootErrorHandlers(tracker: ErrorTracker): ReactRootErrorHandlers {
  return {
    onUncaughtError(error: unknown, errorInfo?: ReactErrorInfo): void {
      tracker.captureException(error, {
        mechanism: { type: "react.uncaught_error", handled: false },
        contexts: buildReactContext(errorInfo),
      });
    },

    onCaughtError(error: unknown, errorInfo?: ReactErrorInfo): void {
      tracker.captureException(error, {
        mechanism: { type: "react.caught_error", handled: true },
        contexts: buildReactContext(errorInfo),
      });
    },

    onRecoverableError(error: unknown, errorInfo?: ReactErrorInfo): void {
      const message =
        error instanceof Error
          ? nonEmpty(error.message) ?? "recoverable react error"
          : typeof error === "string"
            ? nonEmpty(error) ?? "recoverable react error"
            : "recoverable react error";

      const data: Record<string, string> = {};
      if (typeof errorInfo?.componentStack === "string" && errorInfo.componentStack.length > 0) {
        data.componentStack = errorInfo.componentStack;
      }

      tracker.addBreadcrumb({
        type: "default",
        category: "react.recoverable",
        level: "warning",
        message,
        ...(Object.keys(data).length > 0 ? { data } : {}),
      });
    },
  };
}

function createNoopErrorTracker(): ErrorTracker {
  return {
    enabled: false,
    setPrincipal: noop,
    addBreadcrumb: noop,
    captureException: () => undefined,
    installGlobalHandlers: () => noop,
    flush: () => Promise.resolve(true),
    close: () => Promise.resolve(true),
  };
}

function noop(): void {}

function wrapStreamResponse<T extends StreamResponse>(
  res: T,
  tracker: ErrorTracker,
  procedure: string,
): T {
  async function* guardedMessages<M>(source: AsyncIterable<M>): AsyncGenerator<M, void, undefined> {
    try {
      for await (const item of source) {
        yield item;
      }
    } catch (err) {
      handleRpcError(tracker, procedure, err);
      throw err;
    }
  }

  return {
    ...res,
    message: guardedMessages(res.message),
  };
}

function handleRpcError(tracker: ErrorTracker, procedure: string, err: unknown): void {
  const apiErr = parseApiError(err);
  recordRpcBreadcrumb(
    tracker,
    procedure,
    apiErr.status,
    apiErr.code,
    apiErr.requestId,
    apiErr.traceId,
    apiErr.status >= 500 ? "error" : "warning",
  );

  if (!shouldCaptureApiError(apiErr)) {
    return;
  }

  const tags: Record<string, string | number> = {
    "apperr.code": apiErr.code,
    "apperr.kind": apiErr.kind,
    "rpc.procedure": procedure,
    "http.status_code": apiErr.status,
  };
  if (apiErr.requestId) {
    tags["request.id"] = apiErr.requestId;
  }
  if (apiErr.traceId) {
    tags.trace_id = apiErr.traceId;
  }

  const contexts: Record<string, Record<string, unknown>> = {};
  if (apiErr.traceId && isValidOtelTraceId(apiErr.traceId)) {
    contexts.trace = {
      trace_id: apiErr.traceId.toLowerCase(),
      op: "rpc.client",
      description: procedure,
    };
  }

  tracker.captureException(apiErr, {
    level: "error",
    tags,
    contexts: Object.keys(contexts).length > 0 ? contexts : undefined,
    fingerprint: ["memoh-rpc-5xx", procedure, apiErr.code],
    mechanism: { type: "memoh.rpc_client", handled: true },
  });
}

function shouldCaptureApiError(apiErr: MemohApiError): boolean {
  if (apiErr.kind === "canceled" || apiErr.kind === "network") {
    return false;
  }
  return apiErr.status >= 500;
}

function isNonFatalApiError(err: unknown): boolean {
  if (!(err instanceof MemohApiError)) {
    return false;
  }
  return !shouldCaptureApiError(err);
}

function recordRpcBreadcrumb(
  tracker: ErrorTracker,
  procedure: string,
  status: number,
  code: string,
  requestId: string | null | undefined,
  traceId: string | null | undefined,
  level: SeverityLevel,
): void {
  const data: Record<string, string | number> = {
    procedure,
    status,
    code,
  };
  if (requestId) {
    data.request_id = requestId;
  }
  if (traceId) {
    data.trace_id = traceId;
  }

  tracker.addBreadcrumb({
    type: "http",
    category: "rpc",
    level,
    data,
  });
}

function resolveProcedureName(req: {
  readonly service?: { readonly typeName?: string };
  readonly method?: { readonly name?: string };
  readonly url?: string;
}): string {
  const serviceName = nonEmpty(req.service?.typeName);
  const methodName = nonEmpty(req.method?.name);
  if (serviceName && methodName) {
    return `/${serviceName}/${methodName}`;
  }
  if (typeof req.url === "string" && req.url.length > 0) {
    try {
      const pathname = new URL(req.url, "http://localhost").pathname;
      if (pathname.length > 0) {
        return scrubText(pathname);
      }
    } catch {
      return "unknown";
    }
  }
  return "unknown";
}

function buildReactContext(errorInfo?: ReactErrorInfo): Record<string, Record<string, unknown>> {
  return {
    react: {
      componentStack: typeof errorInfo?.componentStack === "string" ? errorInfo.componentStack : "",
    },
  };
}

function resolveSampleRate(configRate: number | undefined, optionRate: number | undefined): number {
  const candidate = optionRate ?? configRate;
  if (typeof candidate !== "number" || !Number.isFinite(candidate) || candidate <= 0) {
    return 1.0;
  }
  return candidate > 1 ? 1.0 : candidate;
}

function resolveTransportFactory(
  transport: ErrorTrackerOptions["transport"],
): ErrorTrackerTransportFactory {
  if (typeof transport === "function") {
    return transport;
  }
  if (transport && typeof transport === "object") {
    return () => transport;
  }
  return makeFetchTransport;
}

export function scrubErrorEvent(
  event: ErrorEvent,
  options?: ScrubErrorEventOptions,
): ErrorEvent {
  const pathRedactors = options?.pathRedactors;

  if (event.user) {
    const rawId = event.user.id;
    const id =
      typeof rawId === "string"
        ? nonEmpty(rawId)
        : typeof rawId === "number"
          ? String(rawId)
          : undefined;
    if (id) {
      event.user = { id };
    } else {
      delete event.user;
    }
  }

  if (event.request) {
    delete event.request.cookies;
    delete event.request.headers;
    delete event.request.data;
    delete event.request.env;
    if (typeof event.request.url === "string") {
      event.request.url = scrubUrlAndSecrets(event.request.url, pathRedactors);
    }
    if (event.request.query_string !== undefined) {
      event.request.query_string = scrubQueryParams(event.request.query_string, pathRedactors);
    }
  }

  if (typeof event.message === "string") {
    event.message = scrubText(event.message, pathRedactors);
  }
  if (typeof event.logentry?.message === "string") {
    event.logentry.message = scrubText(event.logentry.message, pathRedactors);
  }
  if (Array.isArray(event.exception?.values)) {
    for (const ex of event.exception.values) {
      if (typeof ex.value === "string") {
        ex.value = scrubText(ex.value, pathRedactors);
      }
    }
  }

  if (Array.isArray(event.breadcrumbs)) {
    for (const crumb of event.breadcrumbs) {
      if (typeof crumb.message === "string") {
        crumb.message = scrubText(crumb.message, pathRedactors);
      }
      if (crumb.data) {
        let nextData: Record<string, unknown> | undefined;
        if (typeof crumb.data.url === "string") {
          nextData = { ...crumb.data, url: scrubUrlAndSecrets(crumb.data.url, pathRedactors) };
        }
        if (typeof crumb.data.componentStack === "string") {
          nextData = {
            ...(nextData ?? crumb.data),
            componentStack: scrubText(crumb.data.componentStack, pathRedactors),
          };
        }
        if (nextData) {
          crumb.data = nextData;
        }
      }
    }
  }

  const reactCtx = event.contexts?.react;
  if (reactCtx && typeof reactCtx.componentStack === "string") {
    event.contexts = {
      ...event.contexts,
      react: {
        ...reactCtx,
        componentStack: scrubText(reactCtx.componentStack, pathRedactors),
      },
    };
  }

  if (event.tags) {
    for (const [key, value] of Object.entries(event.tags)) {
      if (value === undefined) {
        delete event.tags[key];
      } else if (isSensitiveTagKey(key)) {
        event.tags[key] = REDACTED;
      } else if (typeof value === "string") {
        event.tags[key] = scrubText(value, pathRedactors);
      }
    }
  }

  return event;
}

function scrubUrlAndSecrets(raw: string, pathRedactors?: readonly RegExp[]): string {
  return scrubText(raw, pathRedactors);
}

function scrubText(raw: string, pathRedactors?: readonly RegExp[]): string {
  if (raw === "") {
    return "";
  }
  let out = raw.replace(BEARER_PATTERN, `Bearer ${REDACTED}`);
  if (pathRedactors && pathRedactors.length > 0) {
    for (const pattern of pathRedactors) {
      out = applyPathRedactor(out, pattern);
    }
  }
  return out.replace(QUERY_IN_TEXT_PATTERN, (match) => redactQuerySegment(match));
}

function applyPathRedactor(raw: string, pattern: RegExp): string {
  const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
  return raw.replace(new RegExp(pattern.source, flags), REDACTED);
}

function scrubQueryParams(
  params: NonNullable<NonNullable<ErrorEvent["request"]>["query_string"]>,
  pathRedactors?: readonly RegExp[],
): NonNullable<NonNullable<ErrorEvent["request"]>["query_string"]> {
  if (typeof params === "string") {
    return redactQuerySegment(scrubText(params, pathRedactors));
  }
  if (Array.isArray(params)) {
    return params.map(([key]): [string, string] => [key, REDACTED]);
  }
  const out: Record<string, string> = {};
  for (const key of Object.keys(params)) {
    out[key] = REDACTED;
  }
  return out;
}

function redactQuerySegment(query: string): string {
  if (query === "") {
    return "";
  }
  const hasLeadingQuestion = query.startsWith("?");
  const raw = hasLeadingQuestion ? query.slice(1) : query;
  const redacted = raw
    .split("&")
    .map((part) => {
      if (part === "") {
        return "";
      }
      const eqIdx = part.indexOf("=");
      if (eqIdx < 0) {
        return part;
      }
      const key = part.slice(0, eqIdx);
      return `${key}=${REDACTED}`;
    })
    .join("&");
  return hasLeadingQuestion ? `?${redacted}` : redacted;
}

function isSensitiveTagKey(key: string): boolean {
  const lower = key.trim().toLowerCase();
  return SENSITIVE_TAG_TERMS.some((term) => lower.includes(term));
}

function isValidOtelTraceId(value: string): boolean {
  return TRACE_ID_HEX_PATTERN.test(value) && !ALL_ZERO_TRACE_ID.test(value);
}

function resolveDefaultEventTarget(): GlobalErrorHandlerTarget | undefined {
  if (typeof globalThis === "undefined") {
    return undefined;
  }
  const candidate = globalThis as unknown as Partial<GlobalErrorHandlerTarget>;
  if (
    typeof candidate.addEventListener === "function" &&
    typeof candidate.removeEventListener === "function"
  ) {
    return candidate as GlobalErrorHandlerTarget;
  }
  return undefined;
}

function extractGlobalErrorEvent(event: unknown): unknown {
  if (typeof event === "object" && event !== null) {
    const record = event as { error?: unknown; message?: unknown };
    if (record.error !== undefined) {
      return record.error;
    }
    if (typeof record.message === "string" && record.message.trim().length > 0) {
      return new Error(record.message);
    }
  }
  return event;
}

function extractUnhandledRejectionReason(event: unknown): unknown {
  if (typeof event === "object" && event !== null && "reason" in event) {
    return (event as { reason?: unknown }).reason;
  }
  return event;
}

function nonEmpty(value: string | null | undefined): string | undefined {
  if (!value) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}
