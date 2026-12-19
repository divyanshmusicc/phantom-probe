#import "ProbeRunner.h"
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/dyld_images.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <mach/task_info.h>
#import <dlfcn.h>
#import <crt_externs.h>
#import <sys/sysctl.h>
#import <sys/mount.h>
#import <sys/stat.h>
#import <sys/statvfs.h>
#import <sys/socket.h>
#import <sys/syscall.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <unistd.h>
#import <errno.h>
#import <fcntl.h>
#import <dirent.h>
#import <signal.h>
#import <string.h>
#include <sys/types.h>

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

#define MAX_IMGS 2048
#define MAX_SEGS 12

typedef struct {
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    uint32_t initprot;
    char segname[17];
} GHSeg;

typedef struct {
    const struct mach_header_64 *hdr;
    intptr_t slide;
    char name[PATH_MAX];
    BOOL valid, hasText, hasLinkedit, hasUUID, hasSymtab;
    uint8_t uuid[16];
    uint32_t filetype, ncmds, sizeofcmds, nsyms;
    uint64_t symoff;
    uint64_t textVM, textSize, linkeditVM, linkeditSize;
    int nsegs;
    GHSeg segs[MAX_SEGS];
} GHImg;

static void addRes(NSMutableArray *res, NSString *status, NSString *category, NSString *ident, NSString *detail) {
    [res addObject:@{@"status": status ?: @"INFO",
                     @"category": category ?: @"misc",
                     @"id": ident ?: @"?",
                     @"detail": detail ?: @""}];
}

static NSString *errnoStr(int e) {
    switch (e) {
        case 0: return @"0";
        case EPERM: return [NSString stringWithFormat:@"%d(EPERM)", e];
        case ENOENT: return [NSString stringWithFormat:@"%d(ENOENT)", e];
        case EACCES: return [NSString stringWithFormat:@"%d(EACCES)", e];
        case ENOTDIR: return [NSString stringWithFormat:@"%d(ENOTDIR)", e];
        case EINVAL: return [NSString stringWithFormat:@"%d(EINVAL)", e];
        case EOPNOTSUPP: return [NSString stringWithFormat:@"%d(EOPNOTSUPP)", e];
        default: return [NSString stringWithFormat:@"%d(errno)", e];
    }
}

static const char *cstr(NSString *s) { return s ? s.UTF8String : ""; }

static BOOL bytesContain(const char *buf, size_t len, const char *needle) {
    if (!buf || !needle) return NO;
    size_t nl = strlen(needle);
    if (nl == 0 || nl > len) return NO;
    for (size_t i = 0; i + nl <= len; i++) {
        if (memcmp(buf + i, needle, nl) == 0) return YES;
    }
    return NO;
}

static const char *pathContainingAddrFn(const void *addr) {
    static const char *(*fn)(const void *) = NULL;
    static int tried = 0;
    if (!tried) { tried = 1; fn = (const char *(*)(const void *))dlsym(RTLD_DEFAULT, "dyld_image_path_containing_address"); }
    if (!fn) return NULL;
    return fn(addr);
}

static BOOL sharedCacheContains(const char *path) {
    static bool (*fn)(const char *) = NULL;
    static int tried = 0;
    if (!tried) { tried = 1; fn = (bool (*)(const char *))dlsym(RTLD_DEFAULT, "_dyld_shared_cache_contains_path"); }
    if (!fn) return YES;
    if (!path) return NO;
    return fn(path) ? YES : NO;
}

static int regionProtection(const void *ptr) {
    if (!ptr) return -1;
    vm_address_t addr = (vm_address_t)(uintptr_t)ptr;
    vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    memset(&info, 0, sizeof(info));
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &addr, &size, VM_REGION_BASIC_INFO_64,
                                    (vm_region_info_t)&info, &cnt, &obj);
    if (kr != KERN_SUCCESS) return -1;
    return (int)info.protection;
}

static BOOL parseImage(GHImg *im) {
    if (!im || !im->hdr) return NO;
    const struct mach_header_64 *h = im->hdr;
    if (h->magic != MH_MAGIC_64) return NO;
    im->filetype = h->filetype;
    im->ncmds = h->ncmds;
    im->sizeofcmds = h->sizeofcmds;
    if (h->ncmds > 1024 || h->sizeofcmds > (4u << 20)) return NO;
    const uint8_t *p = (const uint8_t *)h + sizeof(struct mach_header_64);
    const uint8_t *end = p + h->sizeofcmds;
    for (uint32_t i = 0; i < h->ncmds; i++) {
        if (p + 8 > end) return NO;
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmdsize < 8 || p + lc->cmdsize > end) return NO;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sc = (const struct segment_command_64 *)p;
            GHSeg sg;
            memset(&sg, 0, sizeof(sg));
            snprintf(sg.segname, sizeof(sg.segname), "%s", sc->segname);
            sg.vmaddr = sc->vmaddr; sg.vmsize = sc->vmsize;
            sg.fileoff = sc->fileoff; sg.filesize = sc->filesize;
            sg.initprot = sc->initprot;
            if (im->nsegs < MAX_SEGS) im->segs[im->nsegs++] = sg;
            if (strcmp(sc->segname, "__TEXT") == 0) {
                im->hasText = YES; im->textVM = sc->vmaddr; im->textSize = sc->vmsize;
            } else if (strcmp(sc->segname, "__LINKEDIT") == 0) {
                im->hasLinkedit = YES; im->linkeditVM = sc->vmaddr; im->linkeditSize = sc->vmsize;
            }
        } else if (lc->cmd == LC_UUID) {
            const struct uuid_command *uc = (const struct uuid_command *)p;
            memcpy(im->uuid, uc->uuid, 16);
            im->hasUUID = YES;
        } else if (lc->cmd == LC_SYMTAB) {
            const struct symtab_command *st = (const struct symtab_command *)p;
            im->hasSymtab = YES; im->symoff = st->symoff; im->nsyms = st->nsyms;
        }
        p += lc->cmdsize;
    }
    im->valid = YES;
    return YES;
}

static int loadImages(GHImg *imgs, int max) {
    uint32_t n = _dyld_image_count();
    if ((int)n > max) n = (uint32_t)max;
    for (uint32_t i = 0; i < n; i++) {
        GHImg *im = &imgs[i];
        memset(im, 0, sizeof(*im));
        im->hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
        im->slide = _dyld_get_image_vmaddr_slide(i);
        const char *nm = _dyld_get_image_name(i);
        if (nm) snprintf(im->name, sizeof(im->name), "%s", nm);
        if (im->hdr) parseImage(im);
    }
    return (int)n;
}

static BOOL ptrInImages(GHImg *imgs, int n, const void *ptr, int *idxOut) {
    uintptr_t a = (uintptr_t)ptr;
    for (int i = 0; i < n; i++) {
        if (!imgs[i].valid) continue;
        for (int s = 0; s < imgs[i].nsegs; s++) {
            GHSeg *sg = &imgs[i].segs[s];
            if (sg->vmsize == 0) continue;
            uint64_t start = (uint64_t)(uintptr_t)imgs[i].slide + sg->vmaddr;
            uint64_t end = start + sg->vmsize;
            if ((uint64_t)a >= start && (uint64_t)a < end) {
                if (idxOut) *idxOut = i;
                return YES;
            }
        }
    }
    return NO;
}

static const char *baseNameOf(const char *p) {
    if (!p) return "";
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

// ---------------------------------------------------------------------------
// 1. dyld image coherence (aliases, synthetic headers, RTLD_NOLOAD, task_info)
// ---------------------------------------------------------------------------
static void checkDyld(NSMutableArray *res) {
    GHImg *imgs = calloc(MAX_IMGS, sizeof(GHImg));
    if (!imgs) return;
    int n = loadImages(imgs, MAX_IMGS);
    addRes(res, @"INFO", @"dyld", @"DYLD|count",
           [NSString stringWithFormat:@"_dyld_image_count=%d", n]);

    char mainbuf[PATH_MAX]; memset(mainbuf, 0, sizeof(mainbuf));
    uint32_t msz = sizeof(mainbuf);
    if (_NSGetExecutablePath(mainbuf, &msz) != 0) mainbuf[0] = 0;
    NSString *bundlePath = [NSBundle mainBundle].bundlePath;
    const char *bundleC = cstr(bundlePath);
    const char *bundleC2 = (bundleC && strncmp(bundleC, "/private/", 9) == 0) ? bundleC + 8 : NULL;

    if (n > 0) {
        BOOL ok = imgs[0].valid && imgs[0].hdr && (strstr(imgs[0].name, ".app/") != NULL);
        addRes(res, ok ? @"OK" : @"LEAK", @"dyld", @"DYLD|image0",
               [NSString stringWithFormat:@"name=%s hdr=%p filetype=%u (main=%s)",
                imgs[0].name, (void *)imgs[0].hdr, imgs[0].filetype, mainbuf]);
    }

    NSMutableArray *suspects = [NSMutableArray array];
    int nonCache = 0, badHdr = 0, noload = 0, pathBad = 0;

    for (int i = 0; i < n; i++) {
        GHImg *im = &imgs[i];
        if (!im->valid || !im->hdr) {
            addRes(res, @"LEAK", @"dyld", [NSString stringWithFormat:@"DYLD|parse|%d", i],
                   [NSString stringWithFormat:@"invalid Mach-O header for %s (%p)", im->name, (void *)im->hdr]);
            badHdr++;
            continue;
        }
        if (!im->hasText || !im->hasLinkedit || !im->hasUUID) {
            addRes(res, @"LEAK", @"dyld", [NSString stringWithFormat:@"DYLD|hdr|%d", i],
                   [NSString stringWithFormat:@"%s missing segments/uuid (text=%d linkedit=%d uuid=%d type=%u)",
                    im->name, im->hasText, im->hasLinkedit, im->hasUUID, im->filetype]);
            badHdr++;
        }
        const char *nm = im->name;
        BOOL inBundle = (bundleC && bundleC[0] && strstr(nm, bundleC) != NULL) ||
                        (bundleC2 && bundleC2[0] && strstr(nm, bundleC2) != NULL);
        BOOL isSystem = (strncmp(nm, "/System/", 8) == 0) || (strncmp(nm, "/Developer/", 11) == 0);
        BOOL isSpecial = (strstr(nm, "/usr/lib/dyld") != NULL) ||
                         (strstr(nm, "libobjc-trampolines") != NULL) ||
                         (strstr(nm, "/private/preboot/Cryptexes") != NULL);
        BOOL sc = sharedCacheContains(nm);
        if (!sc && !inBundle && !isSystem && !isSpecial) {
            addRes(res, @"LEAK", @"dyld", [NSString stringWithFormat:@"DYLD|noncache|%d", i],
                   [NSString stringWithFormat:@"non-shared-cache image outside app bundle: %s", nm]);
            nonCache++;
        }
        // Synthetic alias headers live outside dyld's real image table:
        // dyld_image_path_containing_address(header) returns NULL for them.
        const char *byAddr = pathContainingAddrFn(im->hdr);
        if (!byAddr) {
            addRes(res, @"LEAK", @"dyld", [NSString stringWithFormat:@"DYLD|hdrpath|%d", i],
                   [NSString stringWithFormat:@"dyld_image_path_containing_address(header=%p) is NULL for %s",
                    (void *)im->hdr, nm]);
            pathBad++;
        } else if (!inBundle && !isSpecial && baseNameOf(byAddr) && baseNameOf(nm) &&
                   strcmp(baseNameOf(byAddr), baseNameOf(nm)) != 0) {
            addRes(res, @"LEAK", @"dyld", [NSString stringWithFormat:@"DYLD|hdrpathmismatch|%d", i],
                   [NSString stringWithFormat:@"header path %s != reported name %s", byAddr, nm]);
            pathBad++;
        }
        // A dyld-listed /usr/lib image must be visible to RTLD_NOLOAD under its reported name.
        if (sc && !inBundle && !isSpecial && i != 0 && strncmp(nm, "/usr/lib/", 9) == 0) {
            void *h = dlopen(nm, RTLD_NOLOAD | RTLD_LAZY);
            if (h) {
                dlclose(h);
            } else {
                addRes(res, @"LEAK", @"dyld", [NSString stringWithFormat:@"DYLD|noload|%d", i],
                       [NSString stringWithFormat:@"dyld lists %s but dlopen(RTLD_NOLOAD) returns NULL", nm]);
                noload++;
                [suspects addObject:@(i)];
            }
        }
    }

    // duplicate names/headers
    for (int i = 0; i < n; i++) {
        if (!imgs[i].valid) continue;
        for (int j = i + 1; j < n; j++) {
            if (!imgs[j].valid) continue;
            if (imgs[i].hdr == imgs[j].hdr && strcmp(imgs[i].name, imgs[j].name) != 0) {
                addRes(res, @"LEAK", @"dyld", [NSString stringWithFormat:@"DYLD|duphdr|%d|%d", i, j],
                       [NSString stringWithFormat:@"same header %p at %d (%s) and %d (%s)",
                        (void *)imgs[i].hdr, i, imgs[i].name, j, imgs[j].name]);
            } else if (imgs[i].hdr != imgs[j].hdr && strcmp(imgs[i].name, imgs[j].name) == 0) {
                addRes(res, @"LEAK", @"dyld", [NSString stringWithFormat:@"DYLD|dupname|%d|%d", i, j],
                       [NSString stringWithFormat:@"duplicate name %s with headers %p and %p",
                        imgs[i].name, (void *)imgs[i].hdr, (void *)imgs[j].hdr]);
            }
        }
    }

    // For images that RTLD_NOLOAD claims are not loaded, actually load the
    // named library and verify whether a distinct real Mach-O header appears.
    for (NSNumber *num in suspects) {
        int i = num.intValue;
        if (i < 0 || i >= n) continue;
        const char *nm = imgs[i].name;
        void *h = dlopen(nm, RTLD_LAZY);
        if (!h) {
            addRes(res, @"WARN", @"dyld", [NSString stringWithFormat:@"DYLD|loadfail|%d", i],
                   [NSString stringWithFormat:@"dlopen(%s) failed for alias suspect", nm]);
            continue;
        }
        uint32_t after = _dyld_image_count();
        if (after > MAX_IMGS) after = MAX_IMGS;
        const struct mach_header *realHdr = NULL;
        int realIdx = -1;
        for (uint32_t j = 0; j < after; j++) {
            const char *jn = _dyld_get_image_name(j);
            const struct mach_header *jh = _dyld_get_image_header(j);
            if (jn && strcmp(jn, nm) == 0 && jh && jh != (const struct mach_header *)imgs[i].hdr) {
                realHdr = jh; realIdx = (int)j; break;
            }
        }
        if (realHdr) {
            addRes(res, @"LEAK", @"dyld", [NSString stringWithFormat:@"DYLD|alias|%d", i],
                   [NSString stringWithFormat:@"%s reported at %d with synthetic header %p; dlopen produced real header %p at index %d",
                    nm, i, (void *)imgs[i].hdr, (void *)realHdr, realIdx]);
        } else {
            addRes(res, @"INFO", @"dyld", [NSString stringWithFormat:@"DYLD|realload|%d", i],
                   [NSString stringWithFormat:@"dlopen(%s) added no matching image with distinct header", nm]);
        }
        dlclose(h);
    }

    // task_info(TASK_DYLD_INFO) must agree with _dyld_* APIs.
    struct task_dyld_info tdi; memset(&tdi, 0, sizeof(tdi));
    mach_msg_type_number_t tcnt = TASK_DYLD_INFO_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&tdi, &tcnt);
    if (kr != KERN_SUCCESS || !tdi.all_image_info_addr) {
        addRes(res, @"WARN", @"dyld", @"DYLD|taskinfo", [NSString stringWithFormat:@"task_info failed kr=%d", kr]);
    } else {
        struct dyld_all_image_infos *ai = (struct dyld_all_image_infos *)(uintptr_t)tdi.all_image_info_addr;
        uint32_t ac = ai ? ai->infoArrayCount : 0;
        uint32_t cur = _dyld_image_count();
        if (!ai || !ai->infoArray) {
            addRes(res, @"LEAK", @"dyld", @"DYLD|taskinfo", @"task_info dyld all_image_info has no infoArray");
        } else if (ac != cur) {
            addRes(res, @"LEAK", @"dyld", @"DYLD|taskinfo",
                   [NSString stringWithFormat:@"task_info infoArrayCount=%u but _dyld_image_count=%u", ac, cur]);
        } else {
            int mism = 0;
            for (uint32_t i = 0; i < cur && i < 4096; i++) {
                const char *an = _dyld_get_image_name(i);
                const struct mach_header *ah = _dyld_get_image_header(i);
                const char *fn = ai->infoArray[i].imageFilePath;
                const struct mach_header *fh = ai->infoArray[i].imageLoadAddress;
                if (!an) an = "";
                if (!fn) fn = "";
                if (strcmp(an, fn) != 0 || ah != fh) mism++;
            }
            addRes(res, mism ? @"LEAK" : @"OK", @"dyld", @"DYLD|taskinfo",
                   [NSString stringWithFormat:@"task_info vs _dyld: count=%u mismatches=%d", cur, mism]);
        }
    }

    addRes(res, (nonCache + badHdr + noload + pathBad > 0) ? @"LEAK" : @"OK", @"dyld", @"DYLD|summary",
           [NSString stringWithFormat:@"images=%d badHdr=%d nonCache=%d rtlNoload=%d hdrPath=%d suspects=%lu",
            n, badHdr, nonCache, noload, pathBad, (unsigned long)suspects.count]);
    free(imgs);
}

// ---------------------------------------------------------------------------
// 2. Function pointer / alias facade checks
// ---------------------------------------------------------------------------
static const char *checkSymBase(const char *p) {
    if (!p) return "";
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static void checkSymbolPointers(NSMutableArray *res) {
    static const char *syms[] = {
        "stat","lstat","access","faccessat","fopen","opendir","readdir","closedir",
        "realpath","open","openat","fstatat","readlink","readlinkat","getxattr","listxattr",
        "sandbox_check","csops","SecTaskCopyValueForEntitlement","dlopen","dladdr",
        "_dyld_get_image_name","_dyld_get_image_header","_dyld_get_image_vmaddr_slide",
        "dyld_image_path_containing_address","task_info","task_set_exception_ports",
        "thread_set_exception_ports","syscall","getenv","sysctlbyname","sysctl","uname",
        "gethostname","SCPreferencesGetValue","MGCopyAnswer","connect","fork","vfork",
        "posix_spawn","sigaction","signal","objc_getClassList","objc_copyClassList",
        "ptrace","statfs","statvfs","getattrlist","fstatfs","getmntinfo","getfsstat",
        "proc_pidinfo","proc_pidfdinfo","proc_regionfilename","vm_read_overwrite",
        "mach_vm_read_overwrite","getifaddrs","host_statistics","host_statistics64",
        "host_info","CNCopySupportedInterfaces","nw_path_uses_interface_type",
        "nw_interface_get_type","dns_configuration_copy","SCDynamicStoreCopyValue",
        "SCDynamicStoreCopyKeyList","SCDynamicStoreCopyMultiple",
        NULL
    };
    GHImg *imgs = calloc(MAX_IMGS, sizeof(GHImg));
    if (!imgs) return;
    int n = loadImages(imgs, MAX_IMGS);
    int checked = 0, suspects = 0, missing = 0, facades = 0;
    for (int k = 0; syms[k]; k++) {
        const char *sym = syms[k];
        void *p = dlsym(RTLD_DEFAULT, sym);
        if (!p) { missing++; continue; }
        checked++;
        Dl_info di; memset(&di, 0, sizeof(di));
        int dok = dladdr(p, &di);
        int idx = -1;
        BOOL inImg = ptrInImages(imgs, n, p, &idx);
        int prot = regionProtection(p);
        const char *dpath = pathContainingAddrFn(p);
        const char *dfile = (dok && di.dli_fname) ? di.dli_fname : NULL;
        BOOL bad = NO;
        const char *why = "ok";
        // API-level coherence: dlsym pointer must resolve to the same loaded image
        // via dladdr and dyld_image_path_containing_address, and dladdr's symbol
        // address must be the queried pointer. This is what real RASP checks do.
        if (!dfile) { bad = YES; why = "dladdr failed"; }
        else if (!dpath) { bad = YES; why = "dyld path NULL"; }
        else if (strcmp(checkSymBase(dfile), checkSymBase(dpath)) != 0) { bad = YES; why = "dladdr path != dyld path"; }
        else if (di.dli_saddr && (uintptr_t)di.dli_saddr != (uintptr_t)p) { bad = YES; why = "dli_saddr != queried ptr"; }
        if (!bad) {
            uint32_t w[6]; memcpy(w, p, sizeof(w));
            if ((w[0] & 0xFFE0001Fu) == 0xD4200000u) { bad = YES; why = "BRK at entry"; }
            else if ((w[0] & 0xFC000000u) == 0x14000000u) {
                int32_t imm = (int32_t)(w[0] << 6) >> 6;
                const void *tgt = (const char *)p + (intptr_t)imm * 4;
                Dl_info ti; memset(&ti, 0, sizeof(ti));
                if (dladdr(tgt, &ti) && ti.dli_fname &&
                    strcmp(checkSymBase(ti.dli_fname), checkSymBase(dfile)) != 0) { bad = YES; why = "entry B leaves image"; }
            }
            for (int i = 0; i < 2 && !bad; i++) {
                if ((w[i] & 0xFF000000u) == 0x58000000u) {
                    uint32_t rt = w[i] & 0x1F;
                    for (int j = i + 1; j < i + 3 && j < 6; j++) {
                        if ((w[j] & 0xFFFFFC1Fu) == 0xD61F0000u && ((w[j] >> 5) & 0x1F) == rt) {
                            int32_t imm19 = (int32_t)(w[i] << 8) >> 13;
                            const uint64_t *lit = (const uint64_t *)((const uint32_t *)p + i + imm19);
                            const void *tgt = (const void *)(uintptr_t)*lit;
                            Dl_info ti; memset(&ti, 0, sizeof(ti));
                            if (!dladdr(tgt, &ti) || !ti.dli_fname ||
                                strcmp(checkSymBase(ti.dli_fname), checkSymBase(dfile)) != 0) { bad = YES; why = "LDR+BR trampoline leaves image"; }
                        }
                    }
                }
            }
        }
        if (!bad && !inImg) {
            // Outside the named image's segment table (stock-prologue alias facade).
            // Accept only a read-only, non-writable readable page.
            BOOL ro = (prot >= 0) && (prot & VM_PROT_READ) && !(prot & VM_PROT_WRITE);
            if (ro) facades++;
            else { bad = YES; why = "facade page not read-only"; }
        }
        if (bad) {
            suspects++;
            addRes(res, @"LEAK", @"hook", [NSString stringWithFormat:@"HOOK|sym|%s", sym],
                   [NSString stringWithFormat:@"ptr=%p dladdr=%s dpath=%s inImage=%d prot=%s (%s)",
                    p, dfile ? dfile : "(none)", dpath ? dpath : "(null)", inImg ? idx : -1,
                    prot < 0 ? "(none)" : [NSString stringWithFormat:@"0x%x", prot].UTF8String, why]);
        }
    }
    addRes(res, (suspects > 0) ? @"LEAK" : @"OK", @"hook", @"HOOK|summary",
           [NSString stringWithFormat:@"checked=%d missing=%d aliasSuspects=%d facades=%d", checked, missing, suspects, facades]);
    free(imgs);
}

// ---------------------------------------------------------------------------
// 3. ObjC IMP provenance (swizzled methods must live inside an image mapping)
// ---------------------------------------------------------------------------
static void checkIMPProvenance(NSMutableArray *res) {
    // API-level provenance: dladdr(IMP) must attribute the implementation to the
    // framework that owns the original method. Phantom's swizzled IMPs live in its
    // hidden image, but dladdr maps chained swizzles back to the stock IMP.
    typedef struct { const char *cls; const char *sel; BOOL classMethod; const char *expect; } ImpTarget;
    static ImpTarget targets[] = {
        {"NSFileManager", "fileExistsAtPath:", NO, "Foundation"},
        {"NSFileManager", "attributesOfItemAtPath:error:", NO, "Foundation"},
        {"NSFileManager", "contentsOfDirectoryAtPath:error:", NO, "Foundation"},
        {"NSUserDefaults", "objectForKey:", NO, "Foundation"},
        {"NSString", "writeToFile:atomically:encoding:error:", NO, "Foundation"},
        {"NSString", "initWithContentsOfFile:encoding:error:", NO, "Foundation"},
        {"NSBundle", "loadAndReturnError:", NO, "Foundation"},
        {"NSBundle", "bundleWithPath:", YES, "Foundation"},
        {"UIApplication", "canOpenURL:", NO, "UIKitCore"},
        {"UIApplication", "openURL:options:completionHandler:", NO, "UIKitCore"},
        {NULL, NULL, NO, NULL}
    };
    int leaks = 0, checked = 0;
    for (int k = 0; targets[k].cls; k++) {
        @try {
            Class c = NSClassFromString([NSString stringWithUTF8String:targets[k].cls]);
            if (!c) continue;
            SEL s = sel_registerName(targets[k].sel);
            Method m = targets[k].classMethod ? class_getClassMethod(c, s) : class_getInstanceMethod(c, s);
            if (!m) continue;
            IMP imp = method_getImplementation(m);
            if (!imp) continue;
            checked++;
            void *vp = (void *)imp;
            Dl_info di; memset(&di, 0, sizeof(di));
            int dok = dladdr(vp, &di);
            int prot = regionProtection(vp);
            BOOL okName = (dok != 0 && di.dli_fname != NULL &&
                           strstr(di.dli_fname, targets[k].expect) != NULL);
            BOOL okProt = (prot < 0) || !(prot & VM_PROT_WRITE);
            if (!okName || !okProt) {
                leaks++;
                addRes(res, @"LEAK", @"objc",
                       [NSString stringWithFormat:@"OBJC|imp|%s|%s", targets[k].cls, targets[k].sel],
                       [NSString stringWithFormat:@"IMP=%p dladdr=%s prot=%s (expected %s)",
                        vp, (dok && di.dli_fname) ? di.dli_fname : "(none)",
                        prot < 0 ? "(none)" : [NSString stringWithFormat:@"0x%x", prot].UTF8String,
                        targets[k].expect]);
            }
        } @catch (NSException *e) {
            addRes(res, @"WARN", @"objc", @"OBJC|imp|err", e.description);
        }
    }
    addRes(res, leaks ? @"LEAK" : @"OK", @"objc", @"OBJC|imp|summary",
           [NSString stringWithFormat:@"checked=%d leaks=%d", checked, leaks]);
}

// ---------------------------------------------------------------------------
// 4. /.file and /usr/sbin/cfprefsd stock-semantics matrix
// ---------------------------------------------------------------------------
static void checkDotFile(NSMutableArray *res) {
    NSFileManager *fm = [NSFileManager defaultManager];

    BOOL e = [fm fileExistsAtPath:@"/.file"];
    addRes(res, !e ? @"OK" : @"LEAK", @"fs", @"FS|/.file|fmExists",
           [NSString stringWithFormat:@"expected absent; observed %@", e ? @"exists" : @"absent"]);

    struct stat st; errno = 0; int r = lstat("/.file", &st); int er = errno;
    addRes(res, (r == -1 && er == EPERM) ? @"OK" : @"LEAK", @"fs", @"FS|/.file|lstat",
           [NSString stringWithFormat:@"expected -1/EPERM; got %d/%@", r, errnoStr(er)]);

    errno = 0; r = access("/.file", F_OK); er = errno;
    addRes(res, (r == 0) ? @"OK" : @"LEAK", @"fs", @"FS|/.file|access_FOK",
           [NSString stringWithFormat:@"expected 0; got %d/%@", r, errnoStr(er)]);

    errno = 0; r = access("/.file", R_OK); er = errno;
    addRes(res, (r == -1 && er == EPERM) ? @"OK" : @"LEAK", @"fs", @"FS|/.file|access_ROK",
           [NSString stringWithFormat:@"expected -1/EPERM; got %d/%@", r, errnoStr(er)]);

    errno = 0; FILE *f = fopen("/.file", "r"); er = errno;
    if (f) fclose(f);
    addRes(res, (!f && er == EPERM) ? @"OK" : @"LEAK", @"fs", @"FS|/.file|fopen",
           [NSString stringWithFormat:@"expected NULL/EPERM; got %s/%@", f ? "open" : "NULL", errnoStr(er)]);

    errno = 0; int fd = open("/.file", O_RDONLY); er = errno;
    if (fd >= 0) close(fd);
    addRes(res, (fd < 0 && er == EPERM) ? @"OK" : @"LEAK", @"fs", @"FS|/.file|open",
           [NSString stringWithFormat:@"expected -1/EPERM; got %d/%@", fd, errnoStr(er)]);

    errno = 0; DIR *d = opendir("/.file"); er = errno;
    if (d) closedir(d);
    addRes(res, (!d && er == ENOTDIR) ? @"OK" : @"LEAK", @"fs", @"FS|/.file|opendir",
           [NSString stringWithFormat:@"expected NULL/ENOTDIR; got %s/%@", d ? "open" : "NULL", errnoStr(er)]);

    char lbuf[64]; errno = 0; ssize_t lr = readlink("/.file", lbuf, sizeof(lbuf)); er = errno;
    addRes(res, (lr == -1 && er == EINVAL) ? @"OK" : @"LEAK", @"fs", @"FS|/.file|readlink",
           [NSString stringWithFormat:@"expected -1/EINVAL; got %zd/%@", lr, errnoStr(er)]);

    char rbuf[PATH_MAX]; errno = 0; char *rr = realpath("/.file", rbuf); er = errno;
    addRes(res, (!rr && er == EPERM) ? @"OK" : @"LEAK", @"fs", @"FS|/.file|realpath",
           [NSString stringWithFormat:@"expected NULL/EPERM; got %s/%@", rr ? rr : "NULL", errnoStr(er)]);

    struct statfs sfs; errno = 0; r = statfs("/.file", &sfs); er = errno;
    addRes(res, (r == 0) ? @"OK" : @"LEAK", @"fs", @"FS|/.file|statfs",
           [NSString stringWithFormat:@"expected 0; got %d/%@", r, errnoStr(er)]);

    struct statvfs sv; errno = 0; r = statvfs("/.file", &sv); er = errno;
    addRes(res, (r == 0) ? @"OK" : @"LEAK", @"fs", @"FS|/.file|statvfs",
           [NSString stringWithFormat:@"expected 0; got %d/%@", r, errnoStr(er)]);

    NSError *lerr = nil;
    NSArray *root = [fm contentsOfDirectoryAtPath:@"/" error:&lerr];
    BOOL hasDotFile = [root containsObject:@".file"];
    addRes(res, hasDotFile ? @"OK" : @"LEAK", @"fs", @"FS|/.file|rootListing",
           [NSString stringWithFormat:@"expected /.file in root listing; observed=%@ (entries=%lu)",
            hasDotFile ? @"present" : @"absent", (unsigned long)root.count]);

    BOOL cfe = [fm fileExistsAtPath:@"/usr/sbin/cfprefsd"];
    addRes(res, !cfe ? @"OK" : @"LEAK", @"fs", @"FS|cfprefsd|fmExists",
           [NSString stringWithFormat:@"expected absent; observed %@", cfe ? @"exists" : @"absent"]);
    errno = 0; f = fopen("/usr/sbin/cfprefsd", "r"); er = errno;
    if (f) fclose(f);
    addRes(res, !f ? @"OK" : @"LEAK", @"fs", @"FS|cfprefsd|fopen",
           [NSString stringWithFormat:@"expected NULL; got %s/%@", f ? "open" : "NULL", errnoStr(er)]);
}

// ---------------------------------------------------------------------------
// 5. sandbox write escape probes
// ---------------------------------------------------------------------------
static void checkSandboxWrites(NSMutableArray *res) {
    NSString *path = @"/private/var/mobile/Library/test_sbiw";
    unlink(path.UTF8String);

    NSError *werr = nil;
    BOOL wok = [@"phantomprobe" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&werr];
    if (wok) unlink(path.UTF8String);
    addRes(res, wok ? @"LEAK" : @"OK", @"sandbox", @"SANDBOX|nsstring_write",
           [NSString stringWithFormat:@"%@ write to %@ -> %@", @"NSString", path,
            wok ? @"SUCCEEDED" : [NSString stringWithFormat:@"denied (%@)", werr.localizedDescription ?: @"error"]]);

    unlink(path.UTF8String);
    BOOL cok = [[NSFileManager defaultManager] createFileAtPath:path contents:[@"x" dataUsingEncoding:NSUTF8StringEncoding] attributes:nil];
    if (cok) unlink(path.UTF8String);
    addRes(res, cok ? @"LEAK" : @"OK", @"sandbox", @"SANDBOX|nsfm_create",
           [NSString stringWithFormat:@"NSFileManager createFileAtPath %@ -> %@", path, cok ? @"SUCCEEDED" : @"denied"]);

    unlink(path.UTF8String);
    errno = 0;
    int fd = open(path.UTF8String, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    int er = errno;
    if (fd >= 0) { (void)write(fd, "x", 1); close(fd); unlink(path.UTF8String); }
    addRes(res, (fd >= 0) ? @"LEAK" : @"OK", @"sandbox", @"SANDBOX|posix_open",
           [NSString stringWithFormat:@"POSIX open(O_CREAT|O_WRONLY) %@ -> %@", path,
            fd >= 0 ? @"SUCCEEDED (sandbox escape)" : [NSString stringWithFormat:@"denied %@", errnoStr(er)]]);
}

// ---------------------------------------------------------------------------
// 6. UTType declarations (Sileo / Filza UTIs)
// ---------------------------------------------------------------------------
static void checkUTIs(NSMutableArray *res) {
    void *h = dlopen("/System/Library/Frameworks/UniformTypeIdentifiers.framework/UniformTypeIdentifiers", RTLD_LAZY);
    if (!h) h = dlopen("/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices", RTLD_LAZY);
    Boolean (*declared)(CFStringRef) = NULL;
    if (h) declared = (Boolean (*)(CFStringRef))dlsym(h, "UTTypeIsDeclared");
    if (!declared) {
        addRes(res, @"WARN", @"uti", @"UTI|hook", @"UTTypeIsDeclared unavailable");
        return;
    }
    const char *ids[] = {"org.debian.deb-archive", "com.sileo.list", "com.sileo.sources", "org.coolstar.sileo-sources", NULL};
    int leaks = 0;
    for (int i = 0; ids[i]; i++) {
        CFStringRef cf = CFStringCreateWithCString(kCFAllocatorDefault, ids[i], kCFStringEncodingUTF8);
        Boolean d = cf ? declared(cf) : 0;
        if (cf) CFRelease(cf);
        if (d) leaks++;
        addRes(res, d ? @"LEAK" : @"OK", @"uti", [NSString stringWithFormat:@"UTI|%s", ids[i]],
               [NSString stringWithFormat:@"UTTypeIsDeclared -> %d", (int)d]);
    }
    addRes(res, leaks ? @"LEAK" : @"OK", @"uti", @"UTI|summary", [NSString stringWithFormat:@"declaredLeaks=%d/4", leaks]);
}

// ---------------------------------------------------------------------------
// 7. jailbreak path visibility matrix
// ---------------------------------------------------------------------------
static void checkJBPaths(NSMutableArray *res) {
    NSArray<NSString *> *paths = @[
        @"/var/jb", @"/var/jb/usr", @"/usr/lib/TweakInject", @"/usr/lib/libellekit.dylib",
        @"/usr/lib/libsandy.dylib", @"/Library/MobileSubstrate/CydiaSubstrate.dylib",
        @"/Library/MobileSubstrate/DynamicLibraries/Phantom.dylib", @"/Applications/Cydia.app",
        @"/Applications/Sileo.app", @"/Applications/Zebra.app", @"/Applications/Filza.app",
        @"/usr/sbin/frida-server", @"/usr/sbin/sshd", @"/bin/bash", @"/private/var/lib/dpkg/status",
        @"/var/lib/dpkg/status", @"/Library/dpkg/info/mobilesubstrate.list",
        @"/var/mobile/Library/Preferences/com.opa334.craneprefs.plist",
        @"/var/mobile/Library/Preferences/xyz.willy.Zebra.plist", @"/.bootstrapped_electra",
        @"/.installed_unc0ver", @"/var/mobile/Library/Preferences/.com.apple.cm",
        @"/var/mobile/Library/Logs/.com.apple.cm.log", @"/var/mobile/Serotonin.jp2",
        @"/var/jb/usr/lib/TweakInject/Phantom.dylib", @"/private/preboot/jb"
    ];
    NSFileManager *fm = [NSFileManager defaultManager];
    int visible = 0;
    for (NSString *p in paths) {
        BOOL fe = [fm fileExistsAtPath:p];
        errno = 0; int ac = access(p.UTF8String, F_OK); int ae = errno;
        struct stat st; errno = 0; int ls = lstat(p.UTF8String, &st); int le = errno;
        errno = 0; FILE *f = fopen(p.UTF8String, "r"); int fe2 = errno; if (f) fclose(f);
        if (fe || ac == 0 || ls == 0 || f) {
            visible++;
            addRes(res, @"LEAK", @"fs", [NSString stringWithFormat:@"FS|jbpath|%@", p],
                   [NSString stringWithFormat:@"fm=%d access=%d/%@ lstat=%d/%@ fopen=%s/%@",
                    fe, ac, errnoStr(ae), ls, errnoStr(le), f ? "open" : "NULL", errnoStr(fe2)]);
        }
    }
    addRes(res, visible ? @"LEAK" : @"OK", @"fs", @"FS|jbpaths|summary",
           [NSString stringWithFormat:@"checked=%lu visible=%d", (unsigned long)paths.count, visible]);
}

// ---------------------------------------------------------------------------
// 8. environment / process args
// ---------------------------------------------------------------------------
static void checkEnvironment(NSMutableArray *res) {
    NSMutableArray<NSString *> *hits = [NSMutableArray array];
    char **envp = *_NSGetEnviron();
    if (envp) {
        for (int i = 0; envp[i] && i < 4096; i++) {
            NSString *s = [NSString stringWithUTF8String:envp[i]];
            if (!s) continue;
            if ([s containsString:@"DYLD_"] || [s containsString:@"JB_"] ||
                [s containsString:@"PHANTOM"] || [s containsString:@"FRIDA"] ||
                [s containsString:@"frida"] || [s containsString:@"/var/jb"] ||
                [s containsString:@"TweakInject"] || [s containsString:@"Phantom"]) {
                [hits addObject:s];
            }
        }
    }
    for (NSString *h in hits) addRes(res, @"LEAK", @"env", @"ENV|var", h);
    if (!hits.count) addRes(res, @"OK", @"env", @"ENV|var", @"no suspicious environment variables");

    // KERN_PROCARGS2
    int mib[3] = {CTL_KERN, KERN_PROCARGS2, getpid()};
    size_t sz = 0;
    if (sysctl(mib, 3, NULL, &sz, NULL, 0) == 0 && sz > 0 && sz < (4u << 20)) {
        char *buf = malloc(sz + 1);
        if (buf) {
            size_t sz2 = sz;
            if (sysctl(mib, 3, buf, &sz2, NULL, 0) == 0) {
                buf[sz2 < sz ? sz2 : sz] = 0;
                NSMutableArray *ph = [NSMutableArray array];
                const char *needles[] = {"DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "JB_", "/var/jb", "TweakInject", "frida", "Phantom.dylib", "libellekit", "procursus", NULL};
                for (int k = 0; needles[k]; k++) {
                    if (bytesContain(buf, sz2, needles[k])) [ph addObject:[NSString stringWithUTF8String:needles[k]]];
                }
                if (ph.count) addRes(res, @"LEAK", @"env", @"ENV|procargs2",
                                     [NSString stringWithFormat:@"KERN_PROCARGS2 contains: %@", [ph componentsJoinedByString:@","]]);
                else addRes(res, @"OK", @"env", @"ENV|procargs2", @"KERN_PROCARGS2 clean");
            }
            free(buf);
        }
    } else {
        addRes(res, @"INFO", @"env", @"ENV|procargs2", @"KERN_PROCARGS2 unavailable");
    }
}

// ---------------------------------------------------------------------------
// 9. process list / ports
// ---------------------------------------------------------------------------
static void checkProcesses(NSMutableArray *res) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t len = 0;
    errno = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0 || len == 0) {
        int e = errno;
        if (e == EPERM || e == EACCES)
            addRes(res, @"OK", @"proc", @"PROC|list", @"KERN_PROC_ALL denied (stock sandbox)");
        else
            addRes(res, @"WARN", @"proc", @"PROC|list", [NSString stringWithFormat:@"KERN_PROC_ALL size query failed errno=%d", e]);
        return;
    }
    len += 4096;
    struct kinfo_proc *kp = malloc(len);
    if (!kp) return;
    if (sysctl(mib, 4, kp, &len, NULL, 0) != 0) {
        addRes(res, @"WARN", @"proc", @"PROC|list", @"KERN_PROC_ALL read failed");
        free(kp); return;
    }
    int count = (int)(len / sizeof(struct kinfo_proc));
    NSMutableSet<NSString *> *found = [NSMutableSet set];
    static const char *tokens[] = {"frida", "sshd", "dropbear", "sileo", "filza", "cydia", "zebra", "ellekit", "jailbreak", "tweak", NULL};
    for (int i = 0; i < count; i++) {
        char comm[17]; memcpy(comm, kp[i].kp_proc.p_comm, 16); comm[16] = 0;
        char low[17]; for (int j = 0; j < 16; j++) { char c = comm[j]; low[j] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; } low[16] = 0;
        for (int t = 0; tokens[t]; t++) {
            if (strstr(low, tokens[t])) {
                [found addObject:[NSString stringWithFormat:@"%s(pid=%d)", comm, kp[i].kp_proc.p_pid]];
                break;
            }
        }
    }
    if (found.count) {
        addRes(res, @"LEAK", @"proc", @"PROC|suspicious",
               [NSString stringWithFormat:@"KERN_PROC_ALL visible processes: %@", [[found allObjects] componentsJoinedByString:@", "]]);
    } else {
        addRes(res, @"OK", @"proc", @"PROC|suspicious",
               [NSString stringWithFormat:@"KERN_PROC_ALL processes=%d, no jailbreak/frida names", count]);
    }
    addRes(res, @"INFO", @"proc", @"PROC|self", [NSString stringWithFormat:@"pid=%d ppid=%d", getpid(), getppid()]);
    free(kp);
}

static void checkPorts(NSMutableArray *res) {
    static const int ports[] = {22, 44, 2222, 4444, 27042, 27043, 46952, 46953, 46954, 46955, 46956, 8080, 8888, 0};
    NSMutableArray<NSString *> *open = [NSMutableArray array];
    for (int i = 0; ports[i]; i++) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) continue;
        struct sockaddr_in a; memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)ports[i]);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int r = connect(s, (struct sockaddr *)&a, sizeof(a));
        if (r == 0) [open addObject:[NSString stringWithFormat:@"%d", ports[i]]];
        close(s);
    }
    if (open.count) addRes(res, @"LEAK", @"port", @"NET|ports", [NSString stringWithFormat:@"connect succeeded: %@", [open componentsJoinedByString:@","]]);
    else addRes(res, @"OK", @"port", @"NET|ports", @"no probed loopback port accepted connect");
}

// ---------------------------------------------------------------------------
// 10. raw sigaction syscall / exception ports
// ---------------------------------------------------------------------------
#ifndef SYS_sigaction
#define GH_SIGACTION_SYSCALL 46
#else
#define GH_SIGACTION_SYSCALL SYS_sigaction
#endif

static void checkRawSignalHandlers(NSMutableArray *res) {
    int sigs[3] = {SIGBUS, SIGSEGV, SIGTRAP};
    const char *names[3] = {"SIGBUS", "SIGSEGV", "SIGTRAP"};
    for (int i = 0; i < 3; i++) {
        struct sigaction old; memset(&old, 0, sizeof(old));
        errno = 0;
        long r = syscall(GH_SIGACTION_SYSCALL, sigs[i], (void *)0, &old);
        int er = errno;
        if (r != 0) {
            addRes(res, @"WARN", @"signal", [NSString stringWithFormat:@"SIG|%s", names[i]],
                   [NSString stringWithFormat:@"raw sigaction syscall failed r=%ld errno=%@", r, errnoStr(er)]);
            continue;
        }
        void *h = (void *)old.__sigaction_u.__sa_handler;
        if (h == (void *)SIG_DFL || h == (void *)SIG_IGN || h == NULL) {
            addRes(res, @"OK", @"signal", [NSString stringWithFormat:@"SIG|%s", names[i]],
                   [NSString stringWithFormat:@"raw handler=%@", h == (void *)SIG_IGN ? @"SIG_IGN" : @"SIG_DFL"]);
        } else {
            int prot = regionProtection(h);
            if (prot >= 0) {
                addRes(res, @"LEAK", @"signal", [NSString stringWithFormat:@"SIG|%s", names[i]],
                       [NSString stringWithFormat:@"raw kernel handler=%p (prot=0x%x) installed while libc wrapper hides it", h, prot]);
            } else {
                addRes(res, @"WARN", @"signal", [NSString stringWithFormat:@"SIG|%s", names[i]],
                       [NSString stringWithFormat:@"raw handler=%p not in readable region", h]);
            }
        }
    }
}

static void checkExceptionPorts(NSMutableArray *res) {
    exception_mask_t masks[EXC_TYPES_COUNT];
    exception_handler_t ports[EXC_TYPES_COUNT];
    exception_behavior_t behaviors[EXC_TYPES_COUNT];
    thread_state_flavor_t flavors[EXC_TYPES_COUNT];
    memset(masks, 0, sizeof(masks)); memset(ports, 0, sizeof(ports));
    mach_msg_type_number_t cnt = EXC_TYPES_COUNT;
    kern_return_t kr = task_get_exception_ports(mach_task_self(), EXC_MASK_ALL, masks, &cnt, ports, behaviors, flavors);
    if (kr != KERN_SUCCESS) {
        addRes(res, @"WARN", @"exception", @"EXC|ports", [NSString stringWithFormat:@"task_get_exception_ports kr=%d", kr]);
        return;
    }
    int nonNull = 0;
    NSMutableArray *desc = [NSMutableArray array];
    for (mach_msg_type_number_t i = 0; i < cnt; i++) {
        if (ports[i] != MACH_PORT_NULL) {
            nonNull++;
            [desc addObject:[NSString stringWithFormat:@"mask=0x%x port=0x%x", masks[i], ports[i]]];
        }
    }
    addRes(res, nonNull ? @"LEAK" : @"OK", @"exception", @"EXC|ports",
           nonNull ? [NSString stringWithFormat:@"non-null exception ports: %@", [desc componentsJoinedByString:@", "]]
                   : [NSString stringWithFormat:@"no exception ports (count=%u)", cnt]);
}

// ---------------------------------------------------------------------------
// 11. URL schemes, ObjC classes, csops
// ---------------------------------------------------------------------------
static void checkURLSchemes(NSMutableArray *res) {
    NSArray<NSString *> *schemes = @[@"cydia", @"sileo", @"zbra", @"filza", @"activator", @"undecimus", @"installer", @"apt-repo"];
    NSMutableArray<NSString *> *open = [NSMutableArray array];
    dispatch_sync(dispatch_get_main_queue(), ^{
        UIApplication *app = [UIApplication sharedApplication];
        for (NSString *s in schemes) {
            NSURL *u = [NSURL URLWithString:[s stringByAppendingString:@"://"]];
            if (u && [app canOpenURL:u]) [open addObject:s];
        }
    });
    if (open.count) addRes(res, @"LEAK", @"scheme", @"SCHEME|jb", [NSString stringWithFormat:@"canOpenURL YES: %@", [open componentsJoinedByString:@","]]);
    else addRes(res, @"OK", @"scheme", @"SCHEME|jb", @"all jailbreak URL schemes blocked");
}

static void checkObjCClasses(NSMutableArray *res) {
    int num = objc_getClassList(NULL, 0);
    if (num <= 0) { addRes(res, @"WARN", @"objc", @"OBJC|classes", @"objc_getClassList returned 0"); return; }
    Class *classes = malloc(sizeof(Class) * (size_t)num);
    int got = objc_getClassList(classes, num);
    unsigned int copyCount = 0;
    Class *copy = objc_copyClassList(&copyCount);
    NSMutableArray<NSString *> *hits = [NSMutableArray array];
    static const char *tokens[] = {"Phantom", "Cydia", "Sileo", "Zebra", "Substrate", "ElleKit", "libhooker", "Frida", "Filza", "TrollStore", "Choicy", NULL};
    for (int i = 0; i < got; i++) {
        const char *nm = class_getName(classes[i]);
        if (!nm) continue;
        for (int t = 0; tokens[t]; t++) {
            if (strstr(nm, tokens[t])) { [hits addObject:[NSString stringWithUTF8String:nm]]; break; }
        }
    }
    if (copy) free(copy);
    addRes(res, (int)copyCount == got ? @"OK" : @"WARN", @"objc", @"OBJC|classes|count",
           [NSString stringWithFormat:@"objc_getClassList=%d objc_copyClassList=%u", got, copyCount]);
    if (hits.count) addRes(res, @"LEAK", @"objc", @"OBJC|classes|suspicious",
                           [NSString stringWithFormat:@"suspicious classes (%lu): %@", (unsigned long)hits.count, [[hits subarrayWithRange:NSMakeRange(0, MIN(hits.count, 20))] componentsJoinedByString:@", "]]);
    else addRes(res, @"OK", @"objc", @"OBJC|classes|suspicious", @"no suspicious class names");
    free(classes);
}

static void checkCsops(NSMutableArray *res) {
    uint32_t flags = 0;
    errno = 0;
    int r = csops(getpid(), 0, &flags, sizeof(flags));
    if (r != 0) {
        addRes(res, @"WARN", @"sec", @"SEC|csops", [NSString stringWithFormat:@"csops failed errno=%@", errnoStr(errno)]);
        return;
    }
    BOOL insecure = (flags & 0x8u) || (flags & 0x04000000u) || (flags & 0x4u);
    BOOL missingReq = !(flags & 0x2000u);
    addRes(res, (insecure || missingReq) ? @"LEAK" : @"OK", @"sec", @"SEC|csops",
           [NSString stringWithFormat:@"flags=0x%08x insecure=%d missingRequireLV=%d", flags, insecure, missingReq]);
}

// ---------------------------------------------------------------------------
// orchestration
// ---------------------------------------------------------------------------
@implementation ProbeRunner

+ (NSDictionary *)runAll {
    NSMutableArray *res = [NSMutableArray array];
#define RUN(expr) @try { expr; } @catch (NSException *e) { addRes(res, @"WARN", @"misc", @"ERR|" #expr, e.description ?: @"exception"); }
    RUN(checkDyld(res));
    RUN(checkSymbolPointers(res));
    RUN(checkIMPProvenance(res));
    RUN(checkDotFile(res));
    RUN(checkSandboxWrites(res));
    RUN(checkUTIs(res));
    RUN(checkJBPaths(res));
    RUN(checkEnvironment(res));
    RUN(checkProcesses(res));
    RUN(checkPorts(res));
    RUN(checkRawSignalHandlers(res));
    RUN(checkExceptionPorts(res));
    RUN(checkURLSchemes(res));
    RUN(checkObjCClasses(res));
    RUN(checkCsops(res));
#undef RUN

    NSInteger leaks = 0, warns = 0, oks = 0, infos = 0;
    for (NSDictionary *r in res) {
        NSString *st = r[@"status"];
        if ([st isEqualToString:@"LEAK"]) leaks++;
        else if ([st isEqualToString:@"WARN"]) warns++;
        else if ([st isEqualToString:@"OK"]) oks++;
        else infos++;
    }
    UIDevice *dev = [UIDevice currentDevice];
    NSDictionary *report = @{
        @"timestamp": [NSDate date].description ?: @"",
        @"bundle": [NSBundle mainBundle].bundleIdentifier ?: @"",
        @"version": [NSBundle mainBundle].infoDictionary[@"CFBundleShortVersionString"] ?: @"",
        @"device": [NSString stringWithFormat:@"%@ %@ %@", dev.model, dev.systemName, dev.systemVersion],
        @"summary": @{@"leak": @(leaks), @"warn": @(warns), @"ok": @(oks), @"info": @(infos), @"total": @(res.count)},
        @"results": res
    };
    return report;
}

+ (NSString *)textReport:(NSDictionary *)report {
    NSMutableString *s = [NSMutableString string];
    NSDictionary *sum = report[@"summary"] ?: @{};
    [s appendFormat:@"PHANTOM PROBE %@\n", report[@"timestamp"] ?: @""];
    [s appendFormat:@"device: %@\n", report[@"device"] ?: @""];
    [s appendFormat:@"LEAK=%@ WARN=%@ OK=%@ INFO=%@ TOTAL=%@\n\n",
     sum[@"leak"] ?: @"0", sum[@"warn"] ?: @"0", sum[@"ok"] ?: @"0", sum[@"info"] ?: @"0", sum[@"total"] ?: @"0"];
    NSArray *results = report[@"results"] ?: @[];
    NSArray *order = @[@"LEAK", @"WARN", @"INFO", @"OK"];
    for (NSString *want in order) {
        for (NSDictionary *r in results) {
            if (![r[@"status"] isEqualToString:want]) continue;
            [s appendFormat:@"[%@] %@ — %@\n", r[@"status"], r[@"id"], r[@"detail"]];
        }
    }
    return s;
}

@end
