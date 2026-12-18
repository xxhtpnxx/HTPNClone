#import <UIKit/UIKit.h>

@interface LSApplicationProxy : NSObject
@property (readonly) NSString *applicationIdentifier;
@property (readonly) NSString *applicationType;
@property (readonly) NSURL *bundleURL;
- (NSString *)localizedName;
@end

@interface LSApplicationWorkspace : NSObject
+ (instancetype)defaultWorkspace;
- (NSArray<LSApplicationProxy *> *)allInstalledApplications;
- (BOOL)openApplicationWithBundleID:(NSString *)bid;
@end

@interface UIImage (Private)
+ (UIImage *)_applicationIconImageForBundleIdentifier:(NSString *)bid format:(int)fmt scale:(CGFloat)scale;
@end

@interface HCApp : NSObject
@property (copy) NSString *bundleID, *name, *path;
@property (copy) NSString *sourceID; // chỉ có ở bản clone
@end

@interface HCShared : NSObject
+ (NSArray<HCApp *> *)userApps;      // app gốc (không gồm clone)
+ (NSArray<HCApp *> *)clones;
+ (NSString *)nextCloneIDFor:(NSString *)bid;
+ (void)runHelper:(NSArray<NSString *> *)args progress:(void (^)(NSString *line))progress done:(void (^)(BOOL ok, NSString *err))done;
@end
