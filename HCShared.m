#import "HCShared.h"
#import <spawn.h>
#import <sys/wait.h>

extern char **environ;
#define POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE 1
int posix_spawnattr_set_persona_np(const posix_spawnattr_t *, uid_t, uint32_t);
int posix_spawnattr_set_persona_uid_np(const posix_spawnattr_t *, uid_t);
int posix_spawnattr_set_persona_gid_np(const posix_spawnattr_t *, uid_t);

static NSString *const kTag = @".htpnclone";

@implementation HCApp
@end

@implementation HCShared

+ (NSArray<HCApp *> *)allApps {
    NSMutableArray *res = [NSMutableArray array];
    for (LSApplicationProxy *p in [[NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace] allInstalledApplications]) {
        if (![p.applicationType isEqualToString:@"User"]) continue;
        NSString *bid = p.applicationIdentifier;
        if (!bid.length || !p.bundleURL) continue;
        HCApp *a = [HCApp new];
        a.bundleID = bid;
        a.name = p.localizedName ?: bid;
        a.path = p.bundleURL.path;
        NSRange r = [bid rangeOfString:kTag options:NSBackwardsSearch];
        if (r.location != NSNotFound) a.sourceID = [bid substringToIndex:r.location];
        [res addObject:a];
    }
    [res sortUsingComparator:^NSComparisonResult(HCApp *a, HCApp *b) {
        return [a.name localizedCaseInsensitiveCompare:b.name];
    }];
    return res;
}

+ (NSArray<HCApp *> *)userApps {
    return [[self allApps] filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"sourceID == nil"]];
}

+ (NSArray<HCApp *> *)clones {
    return [[self allApps] filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"sourceID != nil"]];
}

+ (NSString *)nextCloneIDFor:(NSString *)bid {
    NSSet *used = [NSSet setWithArray:[[self clones] valueForKey:@"bundleID"]];
    for (int i = 1; i < 100; i++) {
        NSString *c = [NSString stringWithFormat:@"%@%@%d", bid, kTag, i];
        if (![used containsObject:c]) return c;
    }
    return [NSString stringWithFormat:@"%@%@%u", bid, kTag, arc4random_uniform(100000)];
}

+ (void)runHelper:(NSArray<NSString *> *)args progress:(void (^)(NSString *))progress done:(void (^)(BOOL, NSString *))done {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *helper = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"htpnclonehelper"];
        int pipefd[2]; pipe(pipefd);
        posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDOUT_FILENO);
        posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDERR_FILENO);
        posix_spawn_file_actions_addclose(&fa, pipefd[0]);
        posix_spawnattr_t attr; posix_spawnattr_init(&attr);
        posix_spawnattr_set_persona_np(&attr, 99, POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE);
        posix_spawnattr_set_persona_uid_np(&attr, 0);
        posix_spawnattr_set_persona_gid_np(&attr, 0);

        NSMutableArray *all = [NSMutableArray arrayWithObject:helper];
        [all addObjectsFromArray:args];
        char **argv = calloc(all.count + 1, sizeof(char *));
        for (NSUInteger i = 0; i < all.count; i++) argv[i] = strdup([all[i] UTF8String]);
        pid_t pid = 0;
        int r = posix_spawn(&pid, argv[0], &fa, &attr, argv, environ);
        close(pipefd[1]);

        NSMutableString *buffer = [NSMutableString string];
        __block NSString *lastErr = nil;
        __block BOOL sawOK = NO;
        char buf[1024]; ssize_t n;
        while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
            NSString *chunk = [[NSString alloc] initWithBytes:buf length:n encoding:NSUTF8StringEncoding] ?: @"";
            [buffer appendString:chunk];
            NSRange nl;
            while ((nl = [buffer rangeOfString:@"\n"]).location != NSNotFound) {
                NSString *line = [buffer substringToIndex:nl.location];
                [buffer deleteCharactersInRange:NSMakeRange(0, nl.location + 1)];
                if ([line hasPrefix:@"LAUNCH:"]) {
                    NSString *bid = [line substringFromIndex:7];
                    dispatch_async(dispatch_get_main_queue(), ^{
                        [[NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace] openApplicationWithBundleID:bid];
                    });
                } else if ([line hasPrefix:@"STEP:"]) {
                    NSString *s = [line substringFromIndex:5];
                    dispatch_async(dispatch_get_main_queue(), ^{ if (progress) progress(s); });
                } else if ([line hasPrefix:@"ERR:"]) {
                    lastErr = [line substringFromIndex:4];
                } else if ([line isEqualToString:@"OK"]) {
                    sawOK = YES;
                }
            }
        }
        close(pipefd[0]);
        int status = -1;
        if (r == 0) waitpid(pid, &status, 0);
        for (NSUInteger i = 0; i < all.count; i++) free(argv[i]);
        free(argv);
        posix_spawn_file_actions_destroy(&fa);
        posix_spawnattr_destroy(&attr);

        BOOL ok = (r == 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0 && sawOK);
        if (r != 0) lastErr = [NSString stringWithFormat:@"Không chạy được helper (lỗi %d)", r];
        dispatch_async(dispatch_get_main_queue(), ^{ done(ok, lastErr ?: @"Lỗi không rõ"); });
    });
}

@end
