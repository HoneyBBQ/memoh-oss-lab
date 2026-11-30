# `@memoh/api-sdk`

Unified TypeScript contract SDK generated from the repository-root `proto/` definitions using **Buf v2**, **`@bufbuild/protobuf` v2**, **`@bufbuild/protoc-gen-es` v2**, **`@connectrpc/connect-web` v2**, and **`@connectrpc/connect-query` v2**.

## Code Generation

From `web/packages/api-sdk`:

```bash
pnpm install
pnpm run generate
```

`@bufbuild/protoc-gen-es` v2 emits both message schemas (`*Schema`) and Connect v2 service descriptors (`GenService`) into `src/gen/**`.

## Transport & TanStack Query Wiring

```tsx
import { createConnectTransport } from "@connectrpc/connect-web";
import { TransportProvider } from "@connectrpc/connect-query";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const queryClient = new QueryClient();

const customerTransport = createConnectTransport({
  baseUrl: import.meta.env.VITE_API_BASE_URL,
  fetch: (input, init) => fetch(input, { ...init, credentials: "include" }),
});

export function ApiProviders({ children }: { children: React.ReactNode }) {
  return (
    <TransportProvider transport={customerTransport}>
      <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
    </TransportProvider>
  );
}
```

## Reading Machine-Readable Domain Errors (`common.v1.ErrorDetail`)

Every backend `*apperr.Error` is translated by `kernel/rpckit` into a canonical `ConnectError` carrying a binary-encoded `common.v1.ErrorDetail` payload. Always inspect `ErrorDetailSchema` rather than matching human-readable error strings:

```ts
import { ConnectError } from "@connectrpc/connect";
import { ErrorDetailSchema } from "./gen/common/v1/errors_pb.js";

export function extractDomainError(err: unknown) {
  const connectErr = ConnectError.from(err);
  const [detail] = connectErr.findDetails(ErrorDetailSchema);
  return {
    rpcCode: connectErr.code,
    domainCode: detail?.code ?? "unknown",
    retryable: detail?.retryable ?? false,
    metadata: detail?.metadata ?? {},
    message: connectErr.rawMessage,
  };
}
```
