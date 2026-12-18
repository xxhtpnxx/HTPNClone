// HTPNCloneIsolate — chỉ hoạt động trong app có bundle id chứa ".htpnclone".
// Đổi tên App Group / nhóm Keychain / IDFV để bản clone không dùng chung dữ liệu với app gốc.
#import <UIKit/UIKit.h>
#import <Security/Security.h>

static NSString *gSuffix = nil;

static NSString *mapG(NSString *g) {
    if (![g isKindOfClass:[NSString class]] || !g.length || [g hasSuffix:gSuffix]) return g;
    return [g stringByAppendingString:gSuffix];
}

static NSDictionary *fixDict(CFDictionaryRef ref) {
    NSDictionary *d = (__bridge NSDictionary *)ref;
    if (![d isKindOfClass:[NSDictionary class]]) return d;
    id g = d[(__bridge id)kSecAttrAccessGroup];
    if (![g isKindOfClass:[NSString class]]) return d;
    NSMutableDictionary *m = [d mutableCopy];
    m[(__bridge id)kSecAttrAccessGroup] = mapG(g);
    return m;
}

%group Clone

%hookf(OSStatus, SecItemAdd, CFDictionaryRef attrs, CFTypeRef *result) {
    return %orig((__bridge CFDictionaryRef)fixDict(attrs), result);
}
%hookf(OSStatus, SecItemCopyMatching, CFDictionaryRef query, CFTypeRef *result) {
    return %orig((__bridge CFDictionaryRef)fixDict(query), result);
}
%hookf(OSStatus, SecItemUpdate, CFDictionaryRef query, CFDictionaryRef attrs) {
    return %orig((__bridge CFDictionaryRef)fixDict(query), (__bridge CFDictionaryRef)fixDict(attrs));
}
%hookf(OSStatus, SecItemDelete, CFDictionaryRef query) {
    return %orig((__bridge CFDictionaryRef)fixDict(query));
}

%hook NSFileManager
- (NSURL *)containerURLForSecurityApplicationGroupIdentifier:(NSString *)g {
    return %orig(mapG(g));
}
%end

%hook NSUserDefaults
- (instancetype)initWithSuiteName:(NSString *)name {
    if ([name hasPrefix:@"group."]) name = mapG(name);
    return %orig(name);
}
%end

%hook UIDevice
- (NSUUID *)identifierForVendor {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *s = [ud stringForKey:@"HTPNCloneIDFV"];
    if (!s) { s = [NSUUID UUID].UUIDString; [ud setObject:s forKey:@"HTPNCloneIDFV"]; }
    return [[NSUUID alloc] initWithUUIDString:s];
}
%end

%end

%ctor {
    NSString *bid = [NSBundle mainBundle].bundleIdentifier;
    NSRange r = [bid rangeOfString:@".htpnclone"];
    if (r.location == NSNotFound) return;
    gSuffix = [bid substringFromIndex:r.location];
    %init(Clone);
}
