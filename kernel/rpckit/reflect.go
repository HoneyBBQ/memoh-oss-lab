package rpckit

import (
	"slices"
	"strings"

	"connectrpc.com/grpcreflect"

	"github.com/felinics/memoh/v2/kernel/httpkit"
)

const reflectionMethodName = "ServerReflectionInfo"

// MountReflection explicitly mounts gRPC Server Reflection v1 and v1alpha handlers onto router
// exposing the deduplicated, sorted set of fully-qualified Protobuf service names.
func MountReflection(router *httpkit.Router, services ...string) {
	if router == nil {
		return
	}
	reflector := grpcreflect.NewStaticReflector(normalizeServiceNames(services)...)

	pathV1, handlerV1 := grpcreflect.NewHandlerV1(reflector)
	router.MountConnectProcedures(pathV1, []string{pathV1 + reflectionMethodName}, handlerV1)

	pathV1Alpha, handlerV1Alpha := grpcreflect.NewHandlerV1Alpha(reflector)
	router.MountConnectProcedures(pathV1Alpha, []string{pathV1Alpha + reflectionMethodName}, handlerV1Alpha)
}

// MountReflection explicitly mounts gRPC Server Reflection v1 and v1alpha handlers onto router
// for all ConnectRPC services registered on r.
func (r *ServiceRegistrar) MountReflection(router *httpkit.Router) {
	if r == nil || router == nil {
		return
	}
	MountReflection(router, r.RegisteredServices()...)
}

func normalizeServiceName(raw string) string {
	return strings.Trim(strings.TrimSpace(raw), "/")
}

func normalizeServiceNames(services []string) []string {
	if len(services) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(services))
	out := make([]string, 0, len(services))
	for _, raw := range services {
		name := normalizeServiceName(raw)
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}
