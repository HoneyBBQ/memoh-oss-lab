package rpckit

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	commonv1 "github.com/felinics/memoh/v2/api/gen/go/memoh/common/v1"
	"github.com/felinics/memoh/v2/kernel/authctx"
	"github.com/felinics/memoh/v2/kernel/httpkit"
)

const reservedAuthenticatedPermission authctx.Permission = "authenticated"

// MethodRule holds the validated 4-axis authorization policy extracted from memoh.common.v1.service_auth and memoh.common.v1.method_auth.
type MethodRule struct {
	// Plane specifies the physical authentication plane declared on the enclosing service.
	Plane commonv1.Plane
	// Auth specifies whether the procedure is public or requires authentication.
	Auth commonv1.AuthRequirement
	// Scope specifies the customer-plane authorization scope (account or team).
	Scope commonv1.AuthScope
	// AllowMachine reports whether non-interactive machine credentials may invoke the procedure.
	AllowMachine bool
	// Permission specifies the capability permission enforced before procedure execution, if any.
	Permission authctx.Permission
}

// ProcedureMeta records a mounted ConnectRPC procedure and its declared 4-axis authorization policy for offline contract tests.
type ProcedureMeta struct {
	// Procedure is the full ConnectRPC procedure path (e.g. "/pkg.v1.Service/Method").
	Procedure string
	// Plane is the declared physical service plane from memoh.common.v1.service_auth.
	Plane commonv1.Plane
	// Auth is the declared authentication requirement from memoh.common.v1.method_auth.
	Auth commonv1.AuthRequirement
	// Scope is the declared customer-plane authorization scope from memoh.common.v1.method_auth.
	Scope commonv1.AuthScope
	// AllowMachine reports whether machine credentials are permitted by memoh.common.v1.method_auth.
	AllowMachine bool
	// Permission is the declared permission string from memoh.common.v1.method_auth.
	Permission authctx.Permission
	// Annotated reports whether both service_auth and method_auth carried valid extensions matching the registrar plane.
	Annotated bool
}

// ServiceRegistrar mounts ConnectRPC service handlers bound to a single physical plane while
// extracting and enforcing memoh.common.v1.service_auth and memoh.common.v1.method_auth rules.
type ServiceRegistrar struct {
	plane            commonv1.Plane
	mu               sync.RWMutex
	interceptors     []connect.Interceptor
	procedures       []ProcedureMeta
	services         map[string]struct{}
	validationErrors []error
	rules            atomic.Pointer[map[string]MethodRule]
}

type procedureAnnotationError struct {
	Procedure string
	cause     error
}

// NewRegistrar constructs a ServiceRegistrar bound strictly to plane, pre-configured with panic recovery
// and optional ConnectRPC interceptors. It panics if plane is unspecified or unsupported.
func NewRegistrar(plane commonv1.Plane, interceptors ...connect.Interceptor) *ServiceRegistrar {
	if !isValidServicePlane(plane) {
		panic(fmt.Sprintf("rpckit: NewRegistrar requires PLANE_CUSTOMER, PLANE_STAFF, or PLANE_INTERNAL, got %v", plane))
	}
	reg := &ServiceRegistrar{
		plane:    plane,
		services: make(map[string]struct{}),
	}
	empty := make(map[string]MethodRule)
	reg.rules.Store(&empty)
	insertedRecovery := false
	for _, ic := range interceptors {
		if ic == nil {
			continue
		}
		if _, isRecovery := ic.(*recoveryInterceptor); isRecovery {
			insertedRecovery = true
		} else if !insertedRecovery && !isOTelInterceptor(ic) {
			reg.interceptors = append(reg.interceptors, NewRecoveryInterceptor())
			insertedRecovery = true
		}
		reg.interceptors = append(reg.interceptors, ic)
	}
	if !insertedRecovery {
		reg.interceptors = append(reg.interceptors, NewRecoveryInterceptor())
	}
	return reg
}

// MountService is a generic convenience helper binding a Connect handler implementation and constructor onto mux.
func MountService[T any](
	reg *ServiceRegistrar,
	mux *http.ServeMux,
	sd protoreflect.ServiceDescriptor,
	svc T,
	constructor func(T, ...connect.HandlerOption) (string, http.Handler),
) {
	reg.Mount(mux, sd, func(opts ...connect.HandlerOption) (string, http.Handler) {
		return constructor(svc, opts...)
	})
}

// Plane returns the physical listener plane enforced by this registrar.
func (r *ServiceRegistrar) Plane() commonv1.Plane {
	if r == nil {
		return commonv1.Plane_PLANE_UNSPECIFIED
	}
	return r.plane
}

// Use appends additional ConnectRPC interceptors to be applied on subsequent Mount calls.
func (r *ServiceRegistrar) Use(interceptors ...connect.Interceptor) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ic := range interceptors {
		if ic != nil {
			r.interceptors = append(r.interceptors, ic)
		}
	}
}

// HandlerOptions returns the Connect HandlerOptions (including complete-mediation AuthInterceptor) for this registrar.
func (r *ServiceRegistrar) HandlerOptions() []connect.HandlerOption {
	r.mu.RLock()
	chain := make([]connect.Interceptor, 0, len(r.interceptors)+1)
	hasAuth := false
	for _, ic := range r.interceptors {
		if ai, ok := ic.(*authInterceptor); ok && ai.reg == r {
			hasAuth = true
		}
		chain = append(chain, ic)
	}
	r.mu.RUnlock()

	if !hasAuth {
		chain = append(chain, NewAuthInterceptor(r))
	}
	return []connect.HandlerOption{connect.WithInterceptors(chain...)}
}

// Mount extracts memoh.common.v1.service_auth and memoh.common.v1.method_auth extensions from sd, records procedure metadata,
// and mounts the Connect handler onto mux.
func (r *ServiceRegistrar) Mount(
	mux *http.ServeMux,
	sd protoreflect.ServiceDescriptor,
	handlerConstructor func(opts ...connect.HandlerOption) (string, http.Handler),
) {
	r.recordDescriptor(sd)
	if mux == nil || handlerConstructor == nil {
		return
	}
	prefix, handler := handlerConstructor(r.HandlerOptions()...)
	r.recordServicePath(prefix)
	mux.Handle(prefix, wrapConnectHandler(handler))
}

// MountRouter extracts memoh.common.v1.service_auth and memoh.common.v1.method_auth extensions from sd and mounts the Connect
// handler onto an *httpkit.Router.
func (r *ServiceRegistrar) MountRouter(
	rt *httpkit.Router,
	sd protoreflect.ServiceDescriptor,
	handlerConstructor func(opts ...connect.HandlerOption) (string, http.Handler),
) {
	r.recordDescriptor(sd)
	if rt == nil || handlerConstructor == nil {
		return
	}
	prefix, handler := handlerConstructor(r.HandlerOptions()...)
	r.recordServicePath(prefix)
	var procs []string
	if sd != nil {
		methods := sd.Methods()
		procs = make([]string, 0, methods.Len())
		for i := range methods.Len() {
			procs = append(procs, "/"+string(sd.FullName())+"/"+string(methods.Get(i).Name()))
		}
	}
	rt.MountConnectProcedures(prefix, procs, wrapConnectHandler(handler))
}

// Procedures returns a snapshot of all mounted procedures and their authorization metadata.
func (r *ServiceRegistrar) Procedures() []ProcedureMeta {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.procedures)
}

// RegisteredServices returns a deterministic, sorted, deduplicated snapshot of fully-qualified
// ConnectRPC service names registered on r.
func (r *ServiceRegistrar) RegisteredServices() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.services) == 0 {
		return nil
	}
	out := make([]string, 0, len(r.services))
	for svc := range r.services {
		out = append(out, svc)
	}
	slices.Sort(out)
	return out
}

// RuleForProcedure performs a lock-free lookup in the registrar's immutable procedure rule table.
func (r *ServiceRegistrar) RuleForProcedure(procedure string) (MethodRule, bool) {
	if r == nil {
		return MethodRule{}, false
	}
	tbl := r.rules.Load()
	if tbl == nil {
		return MethodRule{}, false
	}
	rule, ok := (*tbl)[procedure]
	return rule, ok
}

// ValidateAllAnnotated returns a descriptive joined error if any mounted service or procedure lacked a valid
// memoh.common.v1.service_auth / memoh.common.v1.method_auth rule matching this registrar's physical plane.
func (r *ServiceRegistrar) ValidateAllAnnotated() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return errors.Join(r.validationErrors...)
}

func (r *ServiceRegistrar) recordDescriptor(sd protoreflect.ServiceDescriptor) {
	if sd == nil {
		r.mu.Lock()
		r.validationErrors = append(r.validationErrors, errors.New("rpckit: nil ServiceDescriptor passed to Mount"))
		r.mu.Unlock()
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	nextRules := maps.Clone(*r.rules.Load())
	servicePlane, svcErr := extractServicePlane(sd, r.plane)
	if svcErr != nil {
		r.recordInvalidServiceLocked(sd, servicePlane, svcErr, nextRules)
		r.rules.Store(&nextRules)
		return
	}
	r.recordServiceNameLocked(string(sd.FullName()))

	methods := sd.Methods()
	for i := range methods.Len() {
		md := methods.Get(i)
		proc := "/" + string(sd.FullName()) + "/" + string(md.Name())

		rule, err := extractMethodRule(servicePlane, proc, md)
		if err != nil {
			r.validationErrors = append(r.validationErrors, &procedureAnnotationError{Procedure: proc, cause: err})
			r.procedures = append(r.procedures, procedureMetaFromRule(proc, rule, false))
			delete(nextRules, proc)
			continue
		}

		if _, exists := nextRules[proc]; exists {
			r.validationErrors = append(r.validationErrors, fmt.Errorf("rpckit: duplicate procedure registration %s", proc))
		}
		nextRules[proc] = rule
		r.procedures = append(r.procedures, procedureMetaFromRule(proc, rule, true))
	}
	r.rules.Store(&nextRules)
}

func (r *ServiceRegistrar) recordServicePath(path string) {
	name := normalizeServiceName(path)
	if name == "" {
		return
	}
	r.mu.Lock()
	r.recordServiceNameLocked(name)
	r.mu.Unlock()
}

func (r *ServiceRegistrar) recordServiceNameLocked(raw string) {
	name := normalizeServiceName(raw)
	if name == "" {
		return
	}
	if r.services == nil {
		r.services = make(map[string]struct{})
	}
	r.services[name] = struct{}{}
}

func (r *ServiceRegistrar) recordInvalidServiceLocked(
	sd protoreflect.ServiceDescriptor,
	servicePlane commonv1.Plane,
	svcErr error,
	nextRules map[string]MethodRule,
) {
	svcPath := "/" + string(sd.FullName()) + "/"
	r.validationErrors = append(r.validationErrors, &procedureAnnotationError{Procedure: svcPath, cause: svcErr})
	methods := sd.Methods()
	for i := range methods.Len() {
		proc := svcPath + string(methods.Get(i).Name())
		delete(nextRules, proc)
		r.procedures = append(r.procedures, ProcedureMeta{
			Procedure: proc,
			Plane:     servicePlane,
			Annotated: false,
		})
	}
}

func (e *procedureAnnotationError) Error() string { return e.cause.Error() }
func (e *procedureAnnotationError) Unwrap() error { return e.cause }

func procedureMetaFromRule(proc string, rule MethodRule, annotated bool) ProcedureMeta {
	return ProcedureMeta{
		Procedure:    proc,
		Plane:        rule.Plane,
		Auth:         rule.Auth,
		Scope:        rule.Scope,
		AllowMachine: rule.AllowMachine,
		Permission:   rule.Permission,
		Annotated:    annotated,
	}
}

func isValidServicePlane(plane commonv1.Plane) bool {
	switch plane {
	case commonv1.Plane_PLANE_CUSTOMER,
		commonv1.Plane_PLANE_STAFF,
		commonv1.Plane_PLANE_INTERNAL:
		return true
	case commonv1.Plane_PLANE_UNSPECIFIED:
		return false
	default:
		return false
	}
}

func isOTelInterceptor(ic connect.Interceptor) bool {
	switch ic.(type) {
	case *otelconnect.Interceptor, *preserveRecordingSpanInterceptor:
		return true
	default:
		return false
	}
}

func extractServicePlane(sd protoreflect.ServiceDescriptor, expected commonv1.Plane) (commonv1.Plane, error) {
	opts := sd.Options()
	if opts == nil || !proto.HasExtension(opts, commonv1.E_ServiceAuth) {
		return commonv1.Plane_PLANE_UNSPECIFIED, fmt.Errorf("rpckit: service %s is missing mandatory (memoh.common.v1.service_auth) option", sd.FullName())
	}
	ext, ok := proto.GetExtension(opts, commonv1.E_ServiceAuth).(*commonv1.ServiceAuthRule)
	if !ok || ext == nil {
		return commonv1.Plane_PLANE_UNSPECIFIED, fmt.Errorf("rpckit: service %s has invalid (memoh.common.v1.service_auth) extension", sd.FullName())
	}
	plane := ext.GetPlane()
	if !isValidServicePlane(plane) {
		return plane, fmt.Errorf("rpckit: service %s has invalid plane %v in (memoh.common.v1.service_auth)", sd.FullName(), plane)
	}
	if plane != expected {
		return plane, fmt.Errorf("rpckit: service %s declares plane %s, cannot mount on %s registrar", sd.FullName(), plane, expected)
	}
	return plane, nil
}

func extractMethodRule(servicePlane commonv1.Plane, proc string, md protoreflect.MethodDescriptor) (MethodRule, error) {
	opts := md.Options()
	if opts == nil || !proto.HasExtension(opts, commonv1.E_MethodAuth) {
		return MethodRule{Plane: servicePlane}, fmt.Errorf("rpckit: procedure %s is missing mandatory (memoh.common.v1.method_auth) option", proc)
	}
	ext, ok := proto.GetExtension(opts, commonv1.E_MethodAuth).(*commonv1.MethodAuthRule)
	if !ok || ext == nil {
		return MethodRule{Plane: servicePlane}, fmt.Errorf("rpckit: procedure %s has invalid (memoh.common.v1.method_auth) extension", proc)
	}
	return validateMethodAuthRule(servicePlane, proc, ext)
}

func validateMethodAuthRule(servicePlane commonv1.Plane, proc string, ext *commonv1.MethodAuthRule) (MethodRule, error) {
	rawPerm := ext.GetPermission()
	trimmedPerm := strings.TrimSpace(rawPerm)
	candidate := MethodRule{
		Plane:        servicePlane,
		Auth:         ext.GetAuth(),
		Scope:        ext.GetScope(),
		AllowMachine: ext.GetAllowMachine(),
		Permission:   authctx.Permission(trimmedPerm),
	}
	if rawPerm != trimmedPerm {
		return candidate, fmt.Errorf("rpckit: procedure %s permission %q must not have leading or trailing whitespace", proc, rawPerm)
	}

	switch candidate.Auth {
	case commonv1.AuthRequirement_AUTH_REQUIREMENT_PUBLIC:
		if err := validatePublicMethodRule(proc, candidate); err != nil {
			return candidate, err
		}
		return candidate, nil
	case commonv1.AuthRequirement_AUTH_REQUIREMENT_REQUIRED:
		if err := validateRequiredMethodRule(proc, candidate); err != nil {
			return candidate, err
		}
		return candidate, nil
	case commonv1.AuthRequirement_AUTH_REQUIREMENT_UNSPECIFIED:
		return candidate, fmt.Errorf("rpckit: procedure %s has AUTH_REQUIREMENT_UNSPECIFIED in (memoh.common.v1.method_auth)", proc)
	default:
		return candidate, fmt.Errorf("rpckit: procedure %s has unknown auth requirement %v in (memoh.common.v1.method_auth)", proc, candidate.Auth)
	}
}

func validatePublicMethodRule(proc string, rule MethodRule) error {
	if rule.Plane == commonv1.Plane_PLANE_INTERNAL {
		return fmt.Errorf("rpckit: PLANE_INTERNAL procedure %s must not use AUTH_REQUIREMENT_PUBLIC", proc)
	}
	if rule.Scope != commonv1.AuthScope_AUTH_SCOPE_UNSPECIFIED {
		return fmt.Errorf("rpckit: AUTH_REQUIREMENT_PUBLIC procedure %s must not set scope (%s)", proc, rule.Scope)
	}
	if rule.AllowMachine {
		return fmt.Errorf("rpckit: AUTH_REQUIREMENT_PUBLIC procedure %s must not set allow_machine=true", proc)
	}
	if rule.Permission != "" {
		return fmt.Errorf("rpckit: AUTH_REQUIREMENT_PUBLIC procedure %s must not set permission %q", proc, rule.Permission)
	}
	return nil
}

func validateRequiredMethodRule(proc string, rule MethodRule) error {
	switch rule.Plane {
	case commonv1.Plane_PLANE_INTERNAL:
		return validateInternalMethodRule(proc, rule)
	case commonv1.Plane_PLANE_STAFF:
		return validateStaffMethodRule(proc, rule)
	case commonv1.Plane_PLANE_CUSTOMER:
		return validateCustomerMethodRule(proc, rule)
	case commonv1.Plane_PLANE_UNSPECIFIED:
		return fmt.Errorf("rpckit: procedure %s has PLANE_UNSPECIFIED", proc)
	default:
		return fmt.Errorf("rpckit: procedure %s has unsupported plane %v", proc, rule.Plane)
	}
}

func validateInternalMethodRule(proc string, rule MethodRule) error {
	if rule.Scope != commonv1.AuthScope_AUTH_SCOPE_UNSPECIFIED {
		return fmt.Errorf("rpckit: PLANE_INTERNAL procedure %s must not set scope (%s)", proc, rule.Scope)
	}
	if rule.AllowMachine {
		return fmt.Errorf("rpckit: PLANE_INTERNAL procedure %s must not set allow_machine=true", proc)
	}
	if rule.Permission != "" {
		return fmt.Errorf("rpckit: PLANE_INTERNAL procedure %s must not set permission %q", proc, rule.Permission)
	}
	return nil
}

func validateStaffMethodRule(proc string, rule MethodRule) error {
	if rule.Scope != commonv1.AuthScope_AUTH_SCOPE_UNSPECIFIED {
		return fmt.Errorf("rpckit: PLANE_STAFF procedure %s must not set scope (%s)", proc, rule.Scope)
	}
	if rule.AllowMachine {
		return fmt.Errorf("rpckit: PLANE_STAFF procedure %s must not set allow_machine=true", proc)
	}
	if rule.Permission != "" && (!strings.HasPrefix(string(rule.Permission), authctx.StaffPermissionPrefix) || len(rule.Permission) <= len(authctx.StaffPermissionPrefix)) {
		return fmt.Errorf("rpckit: PLANE_STAFF procedure %s permission must start with %q, got %q", proc, authctx.StaffPermissionPrefix, rule.Permission)
	}
	return nil
}

func validateCustomerMethodRule(proc string, rule MethodRule) error {
	switch rule.Scope {
	case commonv1.AuthScope_AUTH_SCOPE_ACCOUNT:
		if !rule.AllowMachine {
			if rule.Permission != "" {
				return fmt.Errorf("rpckit: AUTH_SCOPE_ACCOUNT procedure %s with allow_machine=false must omit permission, got %q", proc, rule.Permission)
			}
			return nil
		}
		return validateCustomerPermission(proc, rule.Permission)
	case commonv1.AuthScope_AUTH_SCOPE_TEAM:
		return validateCustomerPermission(proc, rule.Permission)
	case commonv1.AuthScope_AUTH_SCOPE_UNSPECIFIED:
		return fmt.Errorf("rpckit: PLANE_CUSTOMER procedure %s requires AUTH_SCOPE_ACCOUNT or AUTH_SCOPE_TEAM", proc)
	default:
		return fmt.Errorf("rpckit: PLANE_CUSTOMER procedure %s has unsupported scope %v", proc, rule.Scope)
	}
}

func validateCustomerPermission(proc string, perm authctx.Permission) error {
	if perm == "" {
		return fmt.Errorf("rpckit: PLANE_CUSTOMER procedure %s requires a non-empty permission", proc)
	}
	if perm == authctx.Public || perm == reservedAuthenticatedPermission || strings.HasPrefix(string(perm), authctx.StaffPermissionPrefix) {
		return fmt.Errorf("rpckit: PLANE_CUSTOMER procedure %s must not use reserved or staff permission %q", proc, perm)
	}
	return nil
}
