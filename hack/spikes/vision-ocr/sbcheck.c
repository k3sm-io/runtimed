// Spike (see hack/spikes/vision-ocr/README.md). Asks the kernel what this
// process's own sandbox answers for the primitives Vision reaches for, and
// tries each one. It changes nothing: every check is a query or an open that is
// closed again.
//
//   sbcheck [path ...]    each path is tried as a sandbox-extension target
//
// sandbox_check and sandbox_extension_issue_file are libsandbox SPI with no
// public header, so they are declared here. A spike may use them; shipped code
// keeps private SPI behind internal/spicanary.
#include <CoreVideo/CoreVideo.h>
#include <IOKit/IOKitLib.h>
#include <IOSurface/IOSurface.h>
#include <errno.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

enum sandbox_filter_type { SANDBOX_FILTER_NONE, SANDBOX_FILTER_PATH, SANDBOX_FILTER_GLOBAL_NAME };
extern const enum sandbox_filter_type SANDBOX_CHECK_NO_REPORT;
extern int sandbox_check(pid_t pid, const char *operation, enum sandbox_filter_type type, ...);
extern char *sandbox_extension_issue_file(const char *ext, const char *path, uint32_t flags);

static void mach(const char *name) {
  int deny = sandbox_check(getpid(), "mach-lookup", SANDBOX_FILTER_GLOBAL_NAME | SANDBOX_CHECK_NO_REPORT, name);
  mach_port_t port = MACH_PORT_NULL;
  kern_return_t kr = bootstrap_look_up(bootstrap_port, name, &port);
  const char *got = kr == KERN_SUCCESS ? "ok" : kr == BOOTSTRAP_NOT_PRIVILEGED ? "not-privileged"
                  : kr == BOOTSTRAP_UNKNOWN_SERVICE ? "unknown-service" : "other";
  printf("CHECK mach-lookup %-40s policy=%s lookup=%s\n", name, deny ? "deny" : "allow", got);
  if (port != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), port);
}

// Opening the service is what the profile's iokit-open filter sees, as the
// user-client class the kernel maps it to.
static void iokit(const char *cls, uint32_t type) {
  io_service_t s = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching(cls));
  if (!s) {
    printf("CHECK iokit-open  %-40s service=absent\n", cls);
    return;
  }
  io_connect_t c = 0;
  kern_return_t kr = IOServiceOpen(s, mach_task_self(), type, &c);
  printf("CHECK iokit-open  %-40s open=0x%x%s\n", cls, kr,
         kr == KERN_SUCCESS ? " (ok)" : kr == kIOReturnNotPermitted ? " (not permitted)" : "");
  if (c) IOServiceClose(c);
  IOObjectRelease(s);
}

int main(int argc, char **argv) {
  printf("CHECK sandboxed=%d\n", sandbox_check(getpid(), NULL, SANDBOX_FILTER_NONE));

  // The Neural Engine compile service, and two services the pod profile is
  // known to allow, as a control that the query itself works.
  mach("com.apple.appleneuralengine");
  mach("com.apple.appleneuralengine.private");
  mach("com.apple.cfprefsd.daemon");
  mach("com.apple.logd");

  iokit("IOSurfaceRoot", 0);
  iokit("IOAccelerator", 1);

  int w = 64, h = 64, bpe = 4;
  CFNumberRef nw = CFNumberCreate(NULL, kCFNumberIntType, &w);
  CFNumberRef nh = CFNumberCreate(NULL, kCFNumberIntType, &h);
  CFNumberRef nb = CFNumberCreate(NULL, kCFNumberIntType, &bpe);
  const void *keys[] = {kIOSurfaceWidth, kIOSurfaceHeight, kIOSurfaceBytesPerElement};
  const void *vals[] = {nw, nh, nb};
  CFDictionaryRef props = CFDictionaryCreate(NULL, keys, vals, 3, &kCFTypeDictionaryKeyCallBacks,
                                             &kCFTypeDictionaryValueCallBacks);
  IOSurfaceRef surf = IOSurfaceCreate(props);
  printf("CHECK IOSurfaceCreate                              %s\n", surf ? "ok" : "NULL");

  // The buffer Vision's fast path reports it cannot create is IOSurface-backed.
  CVPixelBufferRef plain = NULL;
  CVReturn r1 = CVPixelBufferCreate(NULL, w, h, kCVPixelFormatType_32BGRA, NULL, &plain);
  printf("CHECK CVPixelBufferCreate plain-memory             cvreturn=%d\n", r1);
  CFDictionaryRef empty = CFDictionaryCreate(NULL, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks,
                                             &kCFTypeDictionaryValueCallBacks);
  const void *ak[] = {kCVPixelBufferIOSurfacePropertiesKey};
  const void *av[] = {empty};
  CFDictionaryRef attrs = CFDictionaryCreate(NULL, ak, av, 1, &kCFTypeDictionaryKeyCallBacks,
                                             &kCFTypeDictionaryValueCallBacks);
  CVPixelBufferRef backed = NULL;
  CVReturn r2 = CVPixelBufferCreate(NULL, w, h, kCVPixelFormatType_32BGRA, attrs, &backed);
  printf("CHECK CVPixelBufferCreate iosurface-backed         cvreturn=%d\n", r2);

  // The extension E5RT issues so the Neural Engine daemon can read its model.
  for (int i = 1; i < argc; i++) {
    int deny = sandbox_check(getpid(), "file-issue-extension", SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, argv[i]);
    errno = 0;
    char *tok = sandbox_extension_issue_file("com.apple.app-sandbox.read", argv[i], 0);
    int e = errno;
    printf("CHECK issue-extension %s policy=%s token=%s errno=%d (%s)\n", argv[i], deny ? "deny" : "allow",
           tok ? "yes" : "no", e, strerror(e));
  }
  return 0;
}
