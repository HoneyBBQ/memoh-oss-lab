# `@memoh/api-sdk`

Unified TypeScript contract SDK generated from the repository-root `api/proto/` definitions using **Buf v2**, **`@bufbuild/protobuf` v2**, **`@bufbuild/protoc-gen-es` v2**, **`@connectrpc/connect-web` v2**, and **`@connectrpc/connect-query` v2**.

## Code Generation

From `web/packages/api-sdk` (or via `pnpm --dir web run generate` at repository root):

```bash
pnpm install
pnpm run generate
```

`@bufbuild/protoc-gen-es` v2 emits both message schemas (`*Schema`) and Connect v2 service descriptors (`*Service`) into `src/gen/**`.

## Transport & Client Usage

```ts
import {
  SiteService,
  TeamService,
  apiErrorInterceptor,
  createClient,
  createConnectTransport,
  createErrorTrackingInterceptor,
  initErrorTrackerFromSiteMeta,
} from "@memoh/api-sdk";

// 1. Bootstrap public site metadata first (no error-tracking headers injected).
const bootstrapTransport = createConnectTransport({
  baseUrl: "https://api.example.com",
  fetch: (input, init) => fetch(input, { ...init, credentials: "include" }),
  interceptors: [apiErrorInterceptor],
});
const siteClient = createClient(SiteService, bootstrapTransport);
const siteMeta = await siteClient.getSiteMeta({});

// 2. Initialize isolated Sentry-protocol error tracker (zero-cost Noop if DSN is empty).
const errorTracker = initErrorTrackerFromSiteMeta(siteMeta);

// 3. Attach RPC error tracking + normalization to your app transport.
const transport = createConnectTransport({
  baseUrl: "https://api.example.com",
  fetch: (input, init) => fetch(input, { ...init, credentials: "include" }),
  interceptors: [createErrorTrackingInterceptor(errorTracker), apiErrorInterceptor],
});

const teamClient = createClient(TeamService, transport);
```

Consumers using `@connectrpc/connect-query` can pass the same `transport` to `TransportProvider`, `createQueryOptions`, `useQuery`, and `useMutation`.

## Subpath Entrypoints by Plane

- `@memoh/api-sdk` (default `"."`): Customer/public services (`SiteService`, `AuthService`, `AccountService`, `TeamService`, `CredentialService`, `NotificationService` under `memoh.*.v1`) plus error normalization and error-tracking helpers. Never re-exports staff admin or internal H2C services into customer browser bundles.
- `@memoh/api-sdk/admin`: Staff-plane services (`AccountService`, `AuthService`, `StaffService`, `TeamService`, `NotificationService` under `memoh.*.admin.v1`) and their schemas/types for isolated admin UIs (`:18081`).
- `@memoh/api-sdk/internal`: Internal H2C service descriptors (`AuthzService` under `memoh.iam.authz.v1`) for trusted server/BFF TypeScript consumers (`:19090`).

## Error Tracking & React 19 Integration

`@memoh/api-sdk/error-tracking` (also re-exported from `@memoh/api-sdk`) wraps an isolated `BrowserClient` + `Scope` with `integrations: []`:

- **No cross-origin header injection**: Does not attach `sentry-trace` or `baggage` headers to outgoing `fetch()` requests, avoiding CORS preflight failures.
- **Zero-PII scrubbing & pluggable redactors**: Disables default PII collection (`userInfo`, `cookies`, `httpHeaders`, `httpBodies`, `urlQueryParams`), strips user email/IP/username, request cookies/headers/bodies, `Bearer ...` tokens, and URL query parameter values in `beforeSend`, and accepts optional `pathRedactors: RegExp[]` for deployment-specific path scrubbing (with optional `cellId` tagging for multi-cell deployments).
- **Noise filtering**: `createErrorTrackingInterceptor(tracker)` records sanitized `"rpc"` breadcrumbs on all calls, ignores `4xx`, `canceled` (`AbortError` / `499`), and `network` (`status === 0`) errors, and captures server `5xx` errors with OTel `trace_id`, `request.id`, and deterministic `["memoh-rpc-5xx", procedure, code]` fingerprints.
- **React 19 root error handlers**: Wire `createReactRootErrorHandlers(errorTracker)` into `createRoot` / `hydrateRoot`:

```ts
import { createRoot } from "react-dom/client";
import { createReactRootErrorHandlers } from "@memoh/api-sdk";

const root = createRoot(document.getElementById("root")!, {
  ...createReactRootErrorHandlers(errorTracker),
});

// Optional: attach authenticated principal UUIDs only (no email/username)
errorTracker.setPrincipal({
  actorId: "0195a1b2-...",
  teamId: "0195a1b3-...",
  plane: "customer",
});

// Optional: opt in to window error / unhandledrejection listeners
const uninstallGlobalHandlers = errorTracker.installGlobalHandlers();
```

## Vite Hidden SourceMap Build Configuration

For Vite app builds, emit hidden source maps (`dist/**/*.map` without `//# sourceMappingURL=` comments in served `.js` files), upload them to your Sentry-compatible backend during release builds, and delete `.map` artifacts before publishing static assets:

```ts
import { defineConfig } from "vite";
import {
  MEMOH_SENTRY_BUNDLE_DEFINES,
  MEMOH_VITE_SOURCEMAP_BUILD_OPTIONS,
} from "@memoh/api-sdk/error-tracking";

export default defineConfig({
  define: {
    ...MEMOH_SENTRY_BUNDLE_DEFINES,
  },
  build: {
    ...MEMOH_VITE_SOURCEMAP_BUILD_OPTIONS, // { sourcemap: "hidden" }
  },
});
```

## Wire & Session Contracts

- **Integer precision (`int64 -> bigint`)**: Protobuf `int64` fields decode to TypeScript `bigint`. Never coerce them with `Number()`.
- **Structured domain errors (`MemohApiError`)**: Every backend `*apperr.Error` maps to `ConnectError` carrying binary `memoh.common.v1.ErrorDetail` (`ErrorDetailSchema`). `apiErrorInterceptor` and `parseApiError()` normalize RPC and edge JSON errors into `MemohApiError` (`code`, `kind`, `retryable`, `metadata`, `fieldViolations`) without string matching.
- **Session cookies & CSRF**: Browser sessions use `HttpOnly; SameSite=Lax` cookies (`__Host-memoh_sid` in TLS deployments, `memoh_sid` in local development), protected at the HTTP edge by `Sec-Fetch-Site` validation.
