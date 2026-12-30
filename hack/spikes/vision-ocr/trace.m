// Spike (see hack/spikes/vision-ocr/README.md). A DYLD_INSERT_LIBRARIES
// interposer that logs the sandbox-gated calls a process makes and what each
// returned, as "TRACE ..." lines on stderr. It forwards every call unchanged.
//
// With OCRPROBE_FAKE_EXT set, a refused sandbox_extension_issue_file returns a
// made-up token instead of NULL. That is the counterfactual "what if the
// extension had been issued": the token is not valid anywhere, so it only shows
// what the caller does next.
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <IOSurface/IOSurface.h>
#import <objc/runtime.h>
#import <xpc/xpc.h>
#include <errno.h>
#include <stdarg.h>
#include <string.h>

#define INTERPOSE(new, old)                                                    \
  __attribute__((used)) static struct {                                        \
    const void *n;                                                             \
    const void *o;                                                             \
  } _ip_##old __attribute__((section("__DATA,__interpose"))) = {(const void *)&new, (const void *)&old};

// sandbox_check and sandbox_extension_issue_file are libsandbox SPI with no
// public header, so they are declared here. A spike may use them; shipped code
// keeps private SPI behind internal/spicanary.
enum sandbox_filter_type { SB_NONE, SB_PATH, SB_GLOBAL_NAME };
extern const enum sandbox_filter_type SANDBOX_CHECK_NO_REPORT;
extern int sandbox_check(pid_t, const char *, enum sandbox_filter_type, ...);
extern char *sandbox_extension_issue_file(const char *, const char *, uint32_t);

static void tr(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  if (n > (int)sizeof buf - 1) n = sizeof buf - 1;
  if (n > 0) (void)write(2, buf, (size_t)n);
}

// The last path components are enough to tell the targets apart; the full path
// names a per-run temp bundle.
static const char *tail(const char *p) {
  size_t l = strlen(p);
  return l > 60 ? p + l - 60 : p;
}

static kern_return_t trace_IOServiceOpen(io_service_t s, task_port_t t, uint32_t type, io_connect_t *c) {
  io_name_t cls = "";
  IOObjectGetClass(s, cls);
  kern_return_t kr = IOServiceOpen(s, t, type, c);
  tr("TRACE iokit-open class=%s kr=0x%x\n", cls, kr);
  return kr;
}
INTERPOSE(trace_IOServiceOpen, IOServiceOpen)

static IOSurfaceRef trace_IOSurfaceCreate(CFDictionaryRef props) {
  IOSurfaceRef r = IOSurfaceCreate(props);
  tr("TRACE IOSurfaceCreate -> %s\n", r ? "ok" : "NULL");
  return r;
}
INTERPOSE(trace_IOSurfaceCreate, IOSurfaceCreate)

static CVReturn trace_CVPixelBufferCreate(CFAllocatorRef a, size_t w, size_t h, OSType f, CFDictionaryRef attrs,
                                          CVPixelBufferRef *out) {
  CVReturn r = CVPixelBufferCreate(a, w, h, f, attrs, out);
  int backed = attrs && CFDictionaryContainsKey(attrs, kCVPixelBufferIOSurfacePropertiesKey);
  tr("TRACE CVPixelBufferCreate iosurfaceBacked=%d -> %d\n", backed, r);
  return r;
}
INTERPOSE(trace_CVPixelBufferCreate, CVPixelBufferCreate)

static void service(const char *api, const char *name) {
  int deny = sandbox_check(getpid(), "mach-lookup", SB_GLOBAL_NAME | SANDBOX_CHECK_NO_REPORT, name);
  tr("TRACE %s name=%s policy=%s\n", api, name, deny ? "deny" : "allow");
}

static xpc_connection_t trace_xpc_connection_create_mach_service(const char *name, dispatch_queue_t q, uint64_t f) {
  service("xpc-mach-service", name ? name : "(null)");
  return xpc_connection_create_mach_service(name, q, f);
}
INTERPOSE(trace_xpc_connection_create_mach_service, xpc_connection_create_mach_service)

static char *trace_issue_file(const char *ext, const char *path, uint32_t flags) {
  errno = 0;
  char *r = sandbox_extension_issue_file(ext, path, flags);
  int e = errno;
  if (!r && getenv("OCRPROBE_FAKE_EXT")) {
    tr("TRACE issue-extension-file path=...%s FAKED token, real errno=%d\n", tail(path), e);
    return strdup("ocrprobe-fake-token");
  }
  tr("TRACE issue-extension-file class=%s path=...%s -> %s errno=%d\n", ext, tail(path), r ? "token" : "NULL", e);
  errno = e;
  return r;
}
INTERPOSE(trace_issue_file, sandbox_extension_issue_file)

// NSXPCConnection does not reach the C entry point above on every path.
@implementation NSXPCConnection (OCRProbeTrace)
- (instancetype)ocrprobe_initWithMachServiceName:(NSString *)name options:(NSXPCConnectionOptions)options {
  service("NSXPCConnection", name.UTF8String ?: "(null)");
  return [self ocrprobe_initWithMachServiceName:name options:options];
}
@end

__attribute__((constructor)) static void ocrprobe_install(void) {
  Method a = class_getInstanceMethod(NSXPCConnection.class, @selector(initWithMachServiceName:options:));
  Method b = class_getInstanceMethod(NSXPCConnection.class, @selector(ocrprobe_initWithMachServiceName:options:));
  if (a && b) method_exchangeImplementations(a, b);
}
