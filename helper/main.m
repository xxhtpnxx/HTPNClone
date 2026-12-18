// htpnclonehelper — chạy với quyền root (được HTPNClone spawn qua persona).
// Lệnh:
//   htpnclonehelper clone <đường dẫn .app gốc> <bundle id mới> <tên hiển thị>
//   htpnclonehelper uninstall <bundle id clone>
// In tiến trình ra stdout dạng "STEP:<nội dung>", lỗi dạng "ERR:<nội dung>".

#import <Foundation/Foundation.h>
#import <mach-o/loader.h>
#import <mach-o/fat.h>
#import <sys/mman.h>
#import <sys/stat.h>
#import <spawn.h>
#import <unistd.h>
#import <fcntl.h>
#import <dlfcn.h>
#import <zlib.h>
#import <mach/mach.h>
kern_return_t mach_vm_read_overwrite(vm_map_t target_task, mach_vm_address_t address, mach_vm_size_t size, mach_vm_address_t data, mach_vm_size_t *outsize);
#import <mach-o/dyld_images.h>
int proc_listallpids(void *buffer, int buffersize);
int proc_pidpath(int pid, void *buffer, uint32_t buffersize);

extern char **environ;
extern int mremap_encrypted(void *addr, size_t len, uint32_t cryptid, uint32_t cputype, uint32_t cpusubtype);

@interface LSApplicationWorkspace : NSObject
+ (instancetype)defaultWorkspace;
- (BOOL)installApplication:(NSURL *)url withOptions:(NSDictionary *)opts error:(NSError **)err;
- (BOOL)uninstallApplication:(NSString *)bid withOptions:(NSDictionary *)opts;
@end

static void step(NSString *s) { printf("STEP:%s\n", s.UTF8String); fflush(stdout); }
static int fail(NSString *s) { printf("ERR:%s\n", s.UTF8String); fflush(stdout); return 1; }

#pragma mark - Chạy lệnh ngoài

static int runCmd(NSArray<NSString *> *args, NSString **outStr) {
    int pipefd[2]; pipe(pipefd);
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&fa, pipefd[0]);
    char **argv = calloc(args.count + 1, sizeof(char *));
    for (NSUInteger i = 0; i < args.count; i++) argv[i] = strdup(args[i].UTF8String);
    pid_t pid = 0;
    int r = posix_spawn(&pid, argv[0], &fa, NULL, argv, environ);
    close(pipefd[1]);
    NSMutableData *d = [NSMutableData data];
    char buf[4096]; ssize_t n;
    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) [d appendBytes:buf length:n];
    close(pipefd[0]);
    int status = -1;
    if (r == 0) waitpid(pid, &status, 0);
    for (NSUInteger i = 0; i < args.count; i++) free(argv[i]);
    free(argv); posix_spawn_file_actions_destroy(&fa);
    if (outStr) *outStr = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] ?: @"";
    if (r != 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static NSString *ldidPath(void) {
    for (NSString *p in @[@"/var/jb/usr/bin/ldid", @"/usr/bin/ldid", @"/var/jb/usr/local/bin/ldid"])
        if ([[NSFileManager defaultManager] isExecutableFileAtPath:p]) return p;
    return nil;
}

#pragma mark - Mach-O

static BOOL isMachO(NSString *path) {
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return NO;
    uint32_t magic = 0;
    ssize_t n = read(fd, &magic, 4);
    close(fd);
    if (n != 4) return NO;
    return magic == MH_MAGIC_64 || magic == MH_MAGIC || magic == FAT_CIGAM || magic == FAT_MAGIC;
}

// Trả về danh sách offset các slice arm64 trong file (thin = [0]).
static NSArray<NSNumber *> *arm64Slices(int fd) {
    uint32_t magic = 0;
    if (pread(fd, &magic, 4, 0) != 4) return @[];
    if (magic == MH_MAGIC_64) return @[@0];
    if (magic != FAT_CIGAM) return @[];
    struct fat_header fh; pread(fd, &fh, sizeof(fh), 0);
    uint32_t nfat = OSSwapBigToHostInt32(fh.nfat_arch);
    NSMutableArray *res = [NSMutableArray array];
    for (uint32_t i = 0; i < nfat && i < 16; i++) {
        struct fat_arch fa;
        pread(fd, &fa, sizeof(fa), sizeof(fh) + i * sizeof(fa));
        if ((cpu_type_t)OSSwapBigToHostInt32(fa.cputype) == CPU_TYPE_ARM64)
            [res addObject:@(OSSwapBigToHostInt32(fa.offset))];
    }
    return res;
}

// Giải mã FairPlay bằng mremap_encrypted: đọc từ file GỐC, ghi vào file bản sao.
// Trả về 0 = không mã hoá, 1 = đã giải mã, -1 = lỗi
static int decryptMachO(NSString *src, NSString *dst, NSString **err) {
    int fd = open(src.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) { *err = @"không mở được file gốc"; return -1; }
    int result = 0;
    for (NSNumber *sliceNum in arm64Slices(fd)) {
        off_t slice = sliceNum.longLongValue;
        struct mach_header_64 mh;
        if (pread(fd, &mh, sizeof(mh), slice) != sizeof(mh) || mh.magic != MH_MAGIC_64) continue;
        void *cmds = malloc(mh.sizeofcmds);
        pread(fd, cmds, mh.sizeofcmds, slice + sizeof(mh));
        // Đăng ký chữ ký với kernel để được phép map vùng thực thi
        int sigRes = -1;
        uint32_t so = 0;
        for (uint32_t i = 0; i < mh.ncmds && so < mh.sizeofcmds; i++) {
            struct load_command *lc = (struct load_command *)((char *)cmds + so);
            if (lc->cmd == LC_CODE_SIGNATURE) {
                struct linkedit_data_command *cs = (void *)lc;
                fsignatures_t sig = {0};
                sig.fs_file_start = slice;
                sig.fs_blob_start = (void *)(uintptr_t)cs->dataoff;
                sig.fs_blob_size = cs->datasize;
                sigRes = fcntl(fd, F_ADDFILESIGS_RETURN, &sig) == 0 ? 0 : errno;
            }
            so += lc->cmdsize;
        }
        uint32_t off = 0;
        for (uint32_t i = 0; i < mh.ncmds && off < mh.sizeofcmds; i++) {
            struct load_command *lc = (struct load_command *)((char *)cmds + off);
            if (lc->cmd == LC_ENCRYPTION_INFO_64) {
                struct encryption_info_command_64 *ec = (void *)lc;
                if (ec->cryptid != 0 && ec->cryptsize > 0) {
                    long page = getpagesize();
                    off_t fileOff = slice + ec->cryptoff;
                    off_t aligned = fileOff & ~((off_t)page - 1);
                    size_t delta = (size_t)(fileOff - aligned);
                    size_t mapLen = ec->cryptsize + delta;
                    void *m = mmap(NULL, mapLen, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, aligned);
                    int e1 = errno; BOOL execMap = (m != MAP_FAILED);
                    if (m == MAP_FAILED) m = mmap(NULL, mapLen, PROT_READ, MAP_PRIVATE, fd, aligned);
                    if (m == MAP_FAILED) {
                        *err = [NSString stringWithFormat:@"mmap thất bại (errno %d/%d: %s)", e1, errno, strerror(e1)];
                        free(cmds); close(fd); return -1;
                    }
                    int r = mremap_encrypted((char *)m + delta, (size_t)ec->cryptsize, ec->cryptid,
                                             (uint32_t)mh.cputype, (uint32_t)(mh.cpusubtype & ~CPU_SUBTYPE_MASK));
                    if (r != 0) {
                        int e2 = errno;
                        munmap(m, mapLen);
                        *err = [NSString stringWithFormat:@"mremap_encrypted lỗi %d (%s) | exec=%d sig=%d off=0x%llx size=0x%x id=%u sub=0x%x",
                                e2, strerror(e2), execMap, sigRes, (unsigned long long)fileOff, ec->cryptsize, ec->cryptid, mh.cpusubtype];
                        free(cmds); close(fd); return -1;
                    }
                    int dfd = open(dst.fileSystemRepresentation, O_RDWR);
                    if (dfd < 0) { munmap(m, mapLen); *err = @"không ghi được bản sao"; free(cmds); close(fd); return -1; }
                    pwrite(dfd, (char *)m + delta, ec->cryptsize, fileOff);
                    uint32_t zero = 0;
                    off_t idOff = slice + sizeof(mh) + off + offsetof(struct encryption_info_command_64, cryptid);
                    pwrite(dfd, &zero, 4, idOff);
                    close(dfd);
                    munmap(m, mapLen);
                    result = 1;
                }
            }
            off += lc->cmdsize;
        }
        free(cmds);
    }
    close(fd);
    return result;
}


#pragma mark - Giải mã từ bộ nhớ app đang chạy

static BOOL isEncrypted(NSString *path) {
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return NO;
    BOOL enc = NO;
    for (NSNumber *sn in arm64Slices(fd)) {
        off_t slice = sn.longLongValue;
        struct mach_header_64 mh;
        if (pread(fd, &mh, sizeof(mh), slice) != sizeof(mh) || mh.magic != MH_MAGIC_64) continue;
        void *cmds = malloc(mh.sizeofcmds);
        pread(fd, cmds, mh.sizeofcmds, slice + sizeof(mh));
        uint32_t off = 0;
        for (uint32_t i = 0; i < mh.ncmds && off < mh.sizeofcmds; i++) {
            struct load_command *lc = (struct load_command *)((char *)cmds + off);
            if (lc->cmd == LC_ENCRYPTION_INFO_64 && ((struct encryption_info_command_64 *)lc)->cryptid != 0) enc = YES;
            off += lc->cmdsize;
        }
        free(cmds);
    }
    close(fd);
    return enc;
}

static pid_t findPid(NSString *exePath) {
    int n = proc_listallpids(NULL, 0);
    if (n <= 0) return 0;
    pid_t *pids = calloc(n + 64, sizeof(pid_t));
    n = proc_listallpids(pids, (int)((n + 64) * sizeof(pid_t)));
    pid_t found = 0;
    char buf[4096];
    for (int i = 0; i < n && !found; i++) {
        if (pids[i] <= 0) continue;
        memset(buf, 0, sizeof(buf));
        if (proc_pidpath(pids[i], buf, sizeof(buf)) <= 0) continue;
        NSString *pp = @(buf);
        if ([pp hasSuffix:exePath] || [[pp stringByReplacingOccurrencesOfString:@"/private" withString:@""] isEqualToString:exePath]) found = pids[i];
    }
    free(pids);
    return found;
}

static BOOL rread(task_t t, mach_vm_address_t a, void *buf, mach_vm_size_t len) {
    mach_vm_size_t done = 0;
    while (done < len) {
        mach_vm_size_t chunk = MIN(len - done, (mach_vm_size_t)0x100000), got = 0;
        if (mach_vm_read_overwrite(t, a + done, chunk, (mach_vm_address_t)((char *)buf + done), &got) != KERN_SUCCESS || got == 0) return NO;
        done += got;
    }
    return YES;
}

// Danh sách ảnh đã nạp: đường dẫn tương đối trong .app -> địa chỉ nạp
static NSDictionary<NSString *, NSNumber *> *loadedImages(task_t t, NSString *appName) {
    struct task_dyld_info di; mach_msg_type_number_t cnt = TASK_DYLD_INFO_COUNT;
    if (task_info(t, TASK_DYLD_INFO, (task_info_t)&di, &cnt) != KERN_SUCCESS || !di.all_image_info_addr) return @{};
    struct dyld_all_image_infos aii;
    if (!rread(t, di.all_image_info_addr, &aii, sizeof(aii))) return @{};
    if (!aii.infoArray || aii.infoArrayCount == 0 || aii.infoArrayCount > 5000) return @{};
    struct dyld_image_info *arr = calloc(aii.infoArrayCount, sizeof(struct dyld_image_info));
    if (!rread(t, (mach_vm_address_t)aii.infoArray, arr, aii.infoArrayCount * sizeof(struct dyld_image_info))) { free(arr); return @{}; }
    NSMutableDictionary *res = [NSMutableDictionary dictionary];
    NSString *marker = [NSString stringWithFormat:@"/%@/", appName];
    for (uint32_t i = 0; i < aii.infoArrayCount; i++) {
        char path[1024] = {0};
        mach_vm_size_t got = 0;
        mach_vm_read_overwrite(t, (mach_vm_address_t)arr[i].imageFilePath, sizeof(path) - 1, (mach_vm_address_t)path, &got);
        NSString *ps = @(path);
        NSRange r = [ps rangeOfString:marker];
        if (r.location == NSNotFound) continue;
        res[[ps substringFromIndex:r.location + r.length]] = @((uint64_t)arr[i].imageLoadAddress);
    }
    free(arr);
    return res;
}

static BOOL dumpImage(task_t t, mach_vm_address_t addr, NSString *src, NSString *dst, NSString **err) {
    struct mach_header_64 mh;
    if (!rread(t, addr, &mh, sizeof(mh)) || mh.magic != MH_MAGIC_64) { *err = @"đọc header lỗi"; return NO; }
    void *cmds = malloc(mh.sizeofcmds);
    if (!rread(t, addr + sizeof(mh), cmds, mh.sizeofcmds)) { free(cmds); *err = @"đọc load command lỗi"; return NO; }
    // Chọn slice trong file khớp với bản đang chạy
    int fd = open(src.fileSystemRepresentation, O_RDONLY);
    off_t slice = 0;
    for (NSNumber *sn in arm64Slices(fd)) {
        struct mach_header_64 fh;
        pread(fd, &fh, sizeof(fh), sn.longLongValue);
        slice = sn.longLongValue;
        if ((fh.cpusubtype & ~CPU_SUBTYPE_MASK) == (mh.cpusubtype & ~CPU_SUBTYPE_MASK)) break;
    }
    close(fd);
    BOOL ok = YES;
    uint32_t off = 0;
    for (uint32_t i = 0; i < mh.ncmds && off < mh.sizeofcmds; i++) {
        struct load_command *lc = (struct load_command *)((char *)cmds + off);
        if (lc->cmd == LC_ENCRYPTION_INFO_64) {
            struct encryption_info_command_64 *ec = (void *)lc;
            if (ec->cryptid != 0 && ec->cryptsize) {
                void *buf = malloc(ec->cryptsize);
                if (!rread(t, addr + ec->cryptoff, buf, ec->cryptsize)) { free(buf); *err = @"đọc vùng mã hoá lỗi"; ok = NO; break; }
                int dfd = open(dst.fileSystemRepresentation, O_RDWR);
                pwrite(dfd, buf, ec->cryptsize, slice + ec->cryptoff);
                uint32_t zero = 0;
                pwrite(dfd, &zero, 4, slice + sizeof(mh) + off + offsetof(struct encryption_info_command_64, cryptid));
                close(dfd);
                free(buf);
            }
        }
        off += lc->cmdsize;
    }
    free(cmds);
    return ok;
}


#pragma mark - Đóng gói IPA (ZIP không nén)

static void w16(NSFileHandle *h, uint16_t v) { [h writeData:[NSData dataWithBytes:&v length:2]]; }
static void w32(NSFileHandle *h, uint32_t v) { [h writeData:[NSData dataWithBytes:&v length:4]]; }

static BOOL makeIPA(NSString *payloadParent, NSString *ipaPath, NSString **err) {
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createFileAtPath:ipaPath contents:nil attributes:nil];
    NSFileHandle *out = [NSFileHandle fileHandleForWritingAtPath:ipaPath];
    if (!out) { *err = @"không tạo được file IPA"; return NO; }
    NSMutableData *central = [NSMutableData data];
    uint16_t count = 0; uint32_t entries = 0;
    NSMutableArray *items = [NSMutableArray arrayWithObject:@"Payload"];
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:[payloadParent stringByAppendingPathComponent:@"Payload"]];
    for (NSString *rel in en) [items addObject:[@"Payload" stringByAppendingPathComponent:rel]];
    for (NSString *rel in items) {
        NSString *full = [payloadParent stringByAppendingPathComponent:rel];
        struct stat st;
        if (lstat(full.fileSystemRepresentation, &st) != 0) continue;
        BOOL isDir = S_ISDIR(st.st_mode), isLink = S_ISLNK(st.st_mode);
        if (!isDir && !isLink && !S_ISREG(st.st_mode)) continue;
        NSString *name = isDir ? [rel stringByAppendingString:@"/"] : rel;
        NSData *nameData = [name dataUsingEncoding:NSUTF8StringEncoding];
        NSData *linkData = nil;
        uint32_t crc = (uint32_t)crc32(0, Z_NULL, 0), size = 0;
        if (isLink) {
            char lb[1024] = {0};
            ssize_t ln = readlink(full.fileSystemRepresentation, lb, sizeof(lb) - 1);
            linkData = [NSData dataWithBytes:lb length:MAX(ln, 0)];
            crc = (uint32_t)crc32(crc, linkData.bytes, (uInt)linkData.length);
            size = (uint32_t)linkData.length;
        } else if (!isDir) {
            if (st.st_size > 0xFFFFFFF0LL) { *err = @"file quá lớn"; [out closeFile]; return NO; }
            int fd = open(full.fileSystemRepresentation, O_RDONLY);
            char *buf = malloc(1 << 20); ssize_t n;
            while ((n = read(fd, buf, 1 << 20)) > 0) crc = (uint32_t)crc32(crc, (const Bytef *)buf, (uInt)n);
            free(buf); close(fd);
            size = (uint32_t)st.st_size;
        }
        uint32_t localOff = (uint32_t)out.offsetInFile;
        if (out.offsetInFile > 0xFFFFFFF0ULL) { *err = @"IPA vượt 4GB"; [out closeFile]; return NO; }
        // Local header
        w32(out, 0x04034b50); w16(out, 20); w16(out, 0x0800); w16(out, 0); w16(out, 0); w16(out, 0x21);
        w32(out, crc); w32(out, size); w32(out, size);
        w16(out, (uint16_t)nameData.length); w16(out, 0);
        [out writeData:nameData];
        if (isLink) [out writeData:linkData];
        else if (!isDir && size) {
            int fd = open(full.fileSystemRepresentation, O_RDONLY);
            char *buf = malloc(1 << 20); ssize_t n;
            while ((n = read(fd, buf, 1 << 20)) > 0) { @autoreleasepool { [out writeData:[NSData dataWithBytesNoCopy:buf length:n freeWhenDone:NO]]; } }
            free(buf); close(fd);
        }
        // Central directory entry
        uint32_t ext = ((uint32_t)(st.st_mode & 0xFFFF)) << 16; if (isDir) ext |= 0x10;
        uint32_t v32; uint16_t v16;
        #define C32(x) (v32 = (x), [central appendBytes:&v32 length:4])
        #define C16(x) (v16 = (x), [central appendBytes:&v16 length:2])
        C32(0x02014b50); C16(0x0314); C16(20); C16(0x0800); C16(0); C16(0); C16(0x21);
        C32(crc); C32(size); C32(size); C16((uint16_t)nameData.length); C16(0); C16(0); C16(0); C16(0);
        C32(ext); C32(localOff);
        [central appendData:nameData];
        entries++;
    }
    count = (uint16_t)MIN(entries, 0xFFFF);
    uint32_t cdOff = (uint32_t)out.offsetInFile;
    [out writeData:central];
    w32(out, 0x06054b50); w16(out, 0); w16(out, 0); w16(out, count); w16(out, count);
    w32(out, (uint32_t)central.length); w32(out, cdOff); w16(out, 0);
    [out closeFile];
    if (entries > 0xFFFF) { *err = @"quá nhiều file"; return NO; }
    return YES;
}

#pragma mark - Entitlements

static NSMutableDictionary *readEntitlements(NSString *ldid, NSString *binary) {
    NSString *out = nil;
    runCmd(@[ldid, @"-e", binary], &out);
    NSRange r = [out rangeOfString:@"<?xml"];
    if (r.location == NSNotFound) r = [out rangeOfString:@"<plist"];
    if (r.location == NSNotFound) return [NSMutableDictionary dictionary];
    NSData *d = [[out substringFromIndex:r.location] dataUsingEncoding:NSUTF8StringEncoding];
    id obj = [NSPropertyListSerialization propertyListWithData:d options:NSPropertyListMutableContainersAndLeaves format:NULL error:NULL];
    return [obj isKindOfClass:[NSDictionary class]] ? [obj mutableCopy] : [NSMutableDictionary dictionary];
}

static NSDictionary *cloneEntitlements(NSMutableDictionary *ent, NSString *newID) {
    NSString *appID = ent[@"application-identifier"];
    NSString *team = nil;
    if ([appID isKindOfClass:[NSString class]]) {
        NSRange dot = [appID rangeOfString:@"."];
        if (dot.location != NSNotFound) team = [appID substringToIndex:dot.location];
    }
    if (!team) team = ent[@"com.apple.developer.team-identifier"] ?: @"HTPNCLONE0";
    NSString *newAppID = [NSString stringWithFormat:@"%@.%@", team, newID];
    ent[@"application-identifier"] = newAppID;

    // Tách dữ liệu: đổi tên mọi nhóm keychain + App Group sang tên riêng của bản clone
    NSString *suffix = @"";
    NSRange tr = [newID rangeOfString:@".htpnclone"];
    if (tr.location != NSNotFound) suffix = [newID substringFromIndex:tr.location];
    NSMutableArray *groups = [NSMutableArray arrayWithObject:newAppID];
    for (id g in ent[@"keychain-access-groups"] ?: @[]) {
        if (![g isKindOfClass:[NSString class]]) continue;
        NSString *m = [g hasSuffix:suffix] ? g : [g stringByAppendingString:suffix];
        if (![groups containsObject:m]) [groups addObject:m];
    }
    ent[@"keychain-access-groups"] = groups;
    NSMutableArray *appGroups = [NSMutableArray array];
    for (id g in ent[@"com.apple.security.application-groups"] ?: @[])
        if ([g isKindOfClass:[NSString class]]) [appGroups addObject:[g hasSuffix:suffix] ? g : [g stringByAppendingString:suffix]];
    if (appGroups.count) ent[@"com.apple.security.application-groups"] = appGroups;

    // Bỏ các quyền gắn với bản gốc gây xung đột
    [ent removeObjectForKey:@"com.apple.developer.associated-domains"];
    [ent removeObjectForKey:@"com.apple.developer.associated-appclip-app-identifiers"];
    [ent removeObjectForKey:@"com.apple.developer.parent-application-identifiers"];
    [ent removeObjectForKey:@"com.apple.developer.on-demand-install-capable"];
    [ent removeObjectForKey:@"beta-reports-active"];
    return ent;
}

#pragma mark - Clone

static int doClone(NSString *srcApp, NSString *newID, NSString *name) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *ldid = ldidPath();
    if (!ldid) return fail(@"Không tìm thấy ldid. Hãy cài gói ldid trên Sileo.");
    if (![fm fileExistsAtPath:[srcApp stringByAppendingPathComponent:@"Info.plist"]])
        return fail(@"Không tìm thấy app gốc.");

    NSString *work = [@"/var/tmp/HTPNClone" stringByAppendingPathComponent:[NSUUID UUID].UUIDString];
    [fm createDirectoryAtPath:work withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0755} error:nil];
    chmod("/var/tmp/HTPNClone", 0755);
    NSString *dstApp = [work stringByAppendingPathComponent:srcApp.lastPathComponent];

    step(@"Đang sao chép app…");
    NSError *e = nil;
    if (![fm copyItemAtPath:srcApp toPath:dstApp error:&e]) {
        [fm removeItemAtPath:work error:nil];
        return fail([NSString stringWithFormat:@"Sao chép lỗi: %@", e.localizedDescription]);
    }

    step(@"Đang dọn phần mở rộng…");
    for (NSString *sub in @[@"PlugIns", @"Extensions", @"Watch", @"AppClips", @"SC_Info", @"embedded.mobileprovision", @"com.apple.WatchPlaceholder"])
        [fm removeItemAtPath:[dstApp stringByAppendingPathComponent:sub] error:nil];

    // Liệt kê Mach-O
    NSMutableArray<NSString *> *machos = [NSMutableArray array];
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:dstApp];
    NSMutableArray *codeSigDirs = [NSMutableArray array];
    for (NSString *rel in en) {
        NSString *full = [dstApp stringByAppendingPathComponent:rel];
        NSDictionary *attr = en.fileAttributes;
        if ([attr.fileType isEqualToString:NSFileTypeDirectory]) {
            if ([rel.lastPathComponent isEqualToString:@"_CodeSignature"]) [codeSigDirs addObject:full];
            continue;
        }
        if (![attr.fileType isEqualToString:NSFileTypeRegular]) continue;
        if (attr.fileSize < 4096) continue;
        if (isMachO(full)) [machos addObject:rel];
    }
    for (NSString *d in codeSigDirs) [fm removeItemAtPath:d error:nil];

    NSMutableArray<NSString *> *encrypted = [NSMutableArray array];
    for (NSString *rel in machos)
        if (isEncrypted([srcApp stringByAppendingPathComponent:rel])) [encrypted addObject:rel];

    if (encrypted.count) {
        NSDictionary *srcInfo = [NSDictionary dictionaryWithContentsOfFile:[srcApp stringByAppendingPathComponent:@"Info.plist"]];
        NSString *srcExe = srcInfo[@"CFBundleExecutable"], *srcBid = srcInfo[@"CFBundleIdentifier"];
        NSString *exePath = [srcApp stringByAppendingPathComponent:srcExe];
        pid_t pid = findPid(exePath);
        if (!pid) {
            printf("LAUNCH:%s\n", srcBid.UTF8String); fflush(stdout);
            step(@"Đang mở app gốc để giải mã… Đợi vài giây rồi quay lại HTPNClone.");
            for (int i = 0; i < 60 && !pid; i++) { usleep(500000); pid = findPid(exePath); }
        }
        if (!pid) { [fm removeItemAtPath:work error:nil]; return fail(@"Không thấy app gốc đang chạy. Hãy mở app gốc một lần rồi thử lại."); }

        task_t task = MACH_PORT_NULL;
        kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
        if (kr != KERN_SUCCESS) { [fm removeItemAtPath:work error:nil]; return fail([NSString stringWithFormat:@"task_for_pid lỗi %d", kr]); }

        step([NSString stringWithFormat:@"Đang đợi app gốc nạp xong (%lu file mã hoá)…", (unsigned long)encrypted.count]);
        NSString *appName = srcApp.lastPathComponent;
        NSDictionary *imgs = @{};
        NSUInteger lastFound = 0; int stable = 0;
        for (int i = 0; i < 40; i++) {
            imgs = loadedImages(task, appName);
            NSUInteger found = 0;
            for (NSString *rel in encrypted) if (imgs[rel]) found++;
            if (found == encrypted.count) break;
            if (found == lastFound && found > 0) { if (++stable >= 8) break; } else stable = 0;
            lastFound = found;
            usleep(500000);
        }

        step(@"Đang giải mã…");
        NSMutableArray *missing = [NSMutableArray array];
        for (NSString *rel in encrypted) {
            NSString *err = nil;
            NSNumber *addr = imgs[rel];
            BOOL ok = NO;
            if (addr) ok = dumpImage(task, addr.unsignedLongLongValue, [srcApp stringByAppendingPathComponent:rel], [dstApp stringByAppendingPathComponent:rel], &err);
            if (!ok) ok = decryptMachO([srcApp stringByAppendingPathComponent:rel], [dstApp stringByAppendingPathComponent:rel], &err) > 0;
            if (!ok) [missing addObject:rel.lastPathComponent];
        }
        mach_port_deallocate(mach_task_self(), task);
        runCmd(@[@"/var/jb/usr/bin/uiopen", @"--bundleid", @"com.htpn.htpnclone"], NULL);
        if (missing.count) {
            [fm removeItemAtPath:work error:nil];
            return fail([NSString stringWithFormat:@"Chưa giải mã được: %@. Hãy dùng app gốc vài giây (lướt, mở các mục) rồi thử lại.", [missing componentsJoinedByString:@", "]]);
        }
    }

    step(@"Đang sửa Info.plist…");
    NSString *infoPath = [dstApp stringByAppendingPathComponent:@"Info.plist"];
    NSMutableDictionary *info = [NSMutableDictionary dictionaryWithContentsOfFile:infoPath];
    if (!info) { [fm removeItemAtPath:work error:nil]; return fail(@"Không đọc được Info.plist"); }
    NSString *exe = info[@"CFBundleExecutable"];
    info[@"CFBundleIdentifier"] = newID;
    info[@"CFBundleDisplayName"] = name;
    [info removeObjectForKey:@"UISupportedDevices"];
    [info removeObjectForKey:@"CFBundleURLTypes"];          // tránh tranh link với app gốc
    [info removeObjectForKey:@"NSUserActivityTypes"];
    info[@"HTPNCloneSource"] = srcApp;
    NSData *pd = [NSPropertyListSerialization dataWithPropertyList:info format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    [pd writeToFile:infoPath atomically:YES];
    // Xoá tên bản địa hoá để tên mới luôn hiện
    for (NSString *f in [fm contentsOfDirectoryAtPath:dstApp error:nil]) {
        if (![f hasSuffix:@".lproj"]) continue;
        NSString *ip = [[dstApp stringByAppendingPathComponent:f] stringByAppendingPathComponent:@"InfoPlist.strings"];
        NSMutableDictionary *s = [NSMutableDictionary dictionaryWithContentsOfFile:ip];
        if (s[@"CFBundleDisplayName"] || s[@"CFBundleName"]) {
            s[@"CFBundleDisplayName"] = name;
            s[@"CFBundleName"] = name;
            [[NSPropertyListSerialization dataWithPropertyList:s format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil] writeToFile:ip atomically:YES];
        }
    }

    step(@"Đang ký lại…");
    NSString *mainRel = exe ?: @"";
    NSString *entPath = [work stringByAppendingPathComponent:@"ent.plist"];
    NSMutableDictionary *ent = readEntitlements(ldid, [srcApp stringByAppendingPathComponent:mainRel]);
    NSData *entData = [NSPropertyListSerialization dataWithPropertyList:cloneEntitlements(ent, newID) format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
    [entData writeToFile:entPath atomically:YES];
    for (NSString *rel in machos) {
        NSString *full = [dstApp stringByAppendingPathComponent:rel];
        NSString *out = nil;
        int r;
        if ([rel isEqualToString:mainRel])
            r = runCmd(@[ldid, [@"-S" stringByAppendingString:entPath], full], &out);
        else
            r = runCmd(@[ldid, @"-S", full], &out);
        if (r != 0) {
            [fm removeItemAtPath:work error:nil];
            return fail([NSString stringWithFormat:@"Ký %@ lỗi: %@", rel.lastPathComponent, out]);
        }
    }
    [fm removeItemAtPath:entPath error:nil];

    // Quyền đọc cho installd
    runCmd(@[@"/var/jb/usr/bin/chmod", @"-R", @"755", work], NULL);

    step(@"Đang đóng gói IPA…");
    NSString *payload = [work stringByAppendingPathComponent:@"Payload"];
    [fm createDirectoryAtPath:payload withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0755} error:nil];
    NSString *payApp = [payload stringByAppendingPathComponent:dstApp.lastPathComponent];
    [fm moveItemAtPath:dstApp toPath:payApp error:nil];
    NSString *ipa = [work stringByAppendingPathComponent:@"clone.ipa"];
    NSString *zerr = nil;
    BOOL ok = NO;
    NSError *ie = nil;
    NSMutableArray *errs = [NSMutableArray array];
    Class LSAW = NSClassFromString(@"LSApplicationWorkspace");
    NSDictionary *opts = @{@"CFBundleIdentifier": newID, @"AllowInstallLocalProvisioned": @YES};
    if (makeIPA(work, ipa, &zerr)) {
        chmod(ipa.fileSystemRepresentation, 0644);
        step(@"Đang cài đặt…");
        ok = [[LSAW defaultWorkspace] installApplication:[NSURL fileURLWithPath:ipa] withOptions:opts error:&ie];
        if (!ok) [errs addObject:[NSString stringWithFormat:@"IPA: %@", ie.localizedDescription ?: @"?"]];
    } else {
        [errs addObject:[NSString stringWithFormat:@"Đóng gói: %@", zerr]];
    }
    if (!ok) {
        NSString *appinst = @"/var/jb/usr/bin/appinst";
        if ([fm isExecutableFileAtPath:appinst] && [fm fileExistsAtPath:ipa]) {
            step(@"Thử cài bằng appinst…");
            NSString *out = nil;
            ok = runCmd(@[appinst, ipa], &out) == 0;
            if (!ok) [errs addObject:[NSString stringWithFormat:@"appinst: %@", [out stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]]];
        }
    }
    if (!ok) {
        ie = nil;
        ok = [[LSAW defaultWorkspace] installApplication:[NSURL fileURLWithPath:payApp]
                                             withOptions:@{@"PackageType": @"Developer", @"CFBundleIdentifier": newID} error:&ie];
        if (!ok) [errs addObject:[NSString stringWithFormat:@"Dev: %@", ie.localizedDescription ?: @"?"]];
    }
    if (!ok) ie = [NSError errorWithDomain:@"HTPNClone" code:1 userInfo:@{NSLocalizedDescriptionKey: [errs componentsJoinedByString:@" | "]}];
    [fm removeItemAtPath:work error:nil];
    if (!ok) return fail([NSString stringWithFormat:@"Cài đặt lỗi: %@.", ie.localizedDescription ?: @"không rõ"]);
    step(@"Xong!");
    printf("OK\n");
    return 0;
}

static int doUninstall(NSString *bid) {
    if ([bid rangeOfString:@".htpnclone"].location == NSNotFound) return fail(@"Chỉ được xoá bản nhân bản.");
    step(@"Đang xoá…");
    Class LSAW = NSClassFromString(@"LSApplicationWorkspace");
    BOOL ok = [[LSAW defaultWorkspace] uninstallApplication:bid withOptions:@{@"PackageType": @"Developer"}];
    if (!ok) return fail(@"Xoá thất bại.");
    printf("OK\n");
    return 0;
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        setuid(0); setgid(0);
        dlopen("/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices", RTLD_NOW);
        dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_NOW);
        if (!NSClassFromString(@"LSApplicationWorkspace")) return fail(@"Không tải được LSApplicationWorkspace");
        if (argc >= 5 && strcmp(argv[1], "clone") == 0)
            return doClone(@(argv[2]), @(argv[3]), @(argv[4]));
        if (argc >= 3 && strcmp(argv[1], "uninstall") == 0)
            return doUninstall(@(argv[2]));
        return fail(@"Sai cú pháp");
    }
}
