#import "RootViewController.h"
#import "HCShared.h"

@interface RootViewController ()
@property (strong) NSArray<HCApp *> *clones, *apps, *filteredApps;
@property (strong) UISearchController *search;
@property (strong) NSCache *icons;
@property (strong) UIAlertController *hud;
@end

@implementation RootViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"HTPNClone";
    self.icons = [NSCache new];
    self.tableView = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStyleInsetGrouped];
    self.tableView.rowHeight = 60;
    self.search = [[UISearchController alloc] initWithSearchResultsController:nil];
    self.search.searchResultsUpdater = self;
    self.search.obscuresBackgroundDuringPresentation = NO;
    self.search.searchBar.placeholder = @"Tìm ứng dụng";
    self.navigationItem.searchController = self.search;
    self.navigationItem.hidesSearchBarWhenScrolling = NO;
    self.refreshControl = [UIRefreshControl new];
    [self.refreshControl addTarget:self action:@selector(reload) forControlEvents:UIControlEventValueChanged];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithImage:[UIImage systemImageNamed:@"info.circle"]
        style:UIBarButtonItemStylePlain target:self action:@selector(showInfo)];
    [self reload];
}

- (void)reload {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSArray *c = [HCShared clones], *a = [HCShared userApps];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.clones = c; self.apps = a;
            [self updateSearchResultsForSearchController:self.search];
            [self.refreshControl endRefreshing];
        });
    });
}

- (void)updateSearchResultsForSearchController:(UISearchController *)sc {
    NSString *q = sc.searchBar.text;
    if (q.length) {
        self.filteredApps = [self.apps filteredArrayUsingPredicate:
            [NSPredicate predicateWithFormat:@"name CONTAINS[cd] %@ OR bundleID CONTAINS[cd] %@", q, q]];
    } else {
        self.filteredApps = self.apps;
    }
    [self.tableView reloadData];
}

- (void)showInfo {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"HTPNClone 1.0.6"
        message:@"• Bản nhân bản có icon riêng, chạy song song với app gốc.\n• Bản clone thường KHÔNG nhận thông báo đẩy.\n• Dữ liệu, tài khoản tách riêng với app gốc.\n• App gốc cập nhật → vào bản clone chọn \"Clone lại\".\n• Cần AppSync Unified và ldid."
        preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}

#pragma mark - Table

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tv { return 2; }

- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)s {
    return s == 0 ? MAX(self.clones.count, 1) : self.filteredApps.count;
}

- (NSString *)tableView:(UITableView *)tv titleForHeaderInSection:(NSInteger)s {
    return s == 0 ? @"Bản nhân bản" : @"Chọn app để nhân bản";
}

- (UIImage *)iconFor:(NSString *)bid {
    UIImage *img = [self.icons objectForKey:bid];
    if (!img) {
        img = [UIImage _applicationIconImageForBundleIdentifier:bid format:0 scale:UIScreen.mainScreen.scale];
        if (img) [self.icons setObject:img forKey:bid];
    }
    return img;
}

- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
    UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:@"c"] ?:
        [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"c"];
    cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
    cell.accessoryType = UITableViewCellAccessoryNone;
    cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    if (ip.section == 0 && self.clones.count == 0) {
        cell.textLabel.text = @"Chưa có bản nhân bản";
        cell.detailTextLabel.text = @"Chọn một app bên dưới để bắt đầu";
        cell.imageView.image = [UIImage systemImageNamed:@"square.on.square"];
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        return cell;
    }
    HCApp *a = ip.section == 0 ? self.clones[ip.row] : self.filteredApps[ip.row];
    cell.textLabel.text = a.name;
    cell.detailTextLabel.text = a.bundleID;
    cell.imageView.image = [self iconFor:a.bundleID];
    cell.accessoryType = ip.section == 0 ? UITableViewCellAccessoryDisclosureIndicator : UITableViewCellAccessoryNone;
    return cell;
}

- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip {
    [tv deselectRowAtIndexPath:ip animated:YES];
    if (ip.section == 0) {
        if (self.clones.count) [self cloneActions:self.clones[ip.row] sourceView:[tv cellForRowAtIndexPath:ip]];
    } else {
        [self askClone:self.filteredApps[ip.row]];
    }
}

- (UISwipeActionsConfiguration *)tableView:(UITableView *)tv trailingSwipeActionsConfigurationForRowAtIndexPath:(NSIndexPath *)ip {
    if (ip.section != 0 || !self.clones.count) return nil;
    HCApp *c = self.clones[ip.row];
    UIContextualAction *del = [UIContextualAction contextualActionWithStyle:UIContextualActionStyleDestructive title:@"Xoá"
        handler:^(UIContextualAction *act, UIView *v, void (^done)(BOOL)) { [self confirmDelete:c]; done(YES); }];
    return [UISwipeActionsConfiguration configurationWithActions:@[del]];
}

#pragma mark - Actions

- (HCApp *)sourceOf:(HCApp *)clone {
    for (HCApp *a in self.apps) if ([a.bundleID isEqualToString:clone.sourceID]) return a;
    return nil;
}

- (void)askClone:(HCApp *)app {
    NSInteger count = [[self.clones filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"sourceID == %@", app.bundleID]] count];
    UIAlertController *a = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"Nhân bản %@", app.name]
        message:@"Đặt tên cho bản nhân bản" preferredStyle:UIAlertControllerStyleAlert];
    [a addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.text = [NSString stringWithFormat:@"%@ %ld", app.name, (long)count + 2];
        tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    }];
    [a addAction:[UIAlertAction actionWithTitle:@"Huỷ" style:UIAlertActionStyleCancel handler:nil]];
    [a addAction:[UIAlertAction actionWithTitle:@"Nhân bản" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        NSString *name = [a.textFields.firstObject.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if (!name.length) name = [app.name stringByAppendingString:@" 2"];
        [self runClone:app newID:[HCShared nextCloneIDFor:app.bundleID] name:name];
    }]];
    [self presentViewController:a animated:YES completion:nil];
}

- (void)runClone:(HCApp *)src newID:(NSString *)newID name:(NSString *)name {
    [self showHUD:@"Đang nhân bản…" message:@"Đang chuẩn bị…"];
    [HCShared runHelper:@[@"clone", src.path, newID, name]
        progress:^(NSString *line) { self.hud.message = line; }
        done:^(BOOL ok, NSString *err) {
            [self.hud dismissViewControllerAnimated:YES completion:^{
                [self.icons removeObjectForKey:newID];
                [self reload];
                [self alert:ok ? @"Thành công" : @"Lỗi"
                    message:ok ? [NSString stringWithFormat:@"Đã tạo \"%@\" trên màn hình chính.", name] : err];
            }];
        }];
}

- (void)cloneActions:(HCApp *)clone sourceView:(UIView *)v {
    HCApp *src = [self sourceOf:clone];
    UIAlertController *s = [UIAlertController alertControllerWithTitle:clone.name message:clone.bundleID
        preferredStyle:UIAlertControllerStyleActionSheet];
    [s addAction:[UIAlertAction actionWithTitle:@"Mở" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        [[NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace] openApplicationWithBundleID:clone.bundleID];
    }]];
    if (src) {
        [s addAction:[UIAlertAction actionWithTitle:@"Clone lại (cập nhật theo app gốc)" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
            [self runClone:src newID:clone.bundleID name:clone.name];
        }]];
        [s addAction:[UIAlertAction actionWithTitle:@"Đổi tên" style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
            UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Đổi tên" message:@"App sẽ được ký lại, dữ liệu vẫn giữ nguyên."
                preferredStyle:UIAlertControllerStyleAlert];
            [a addTextFieldWithConfigurationHandler:^(UITextField *tf) { tf.text = clone.name; }];
            [a addAction:[UIAlertAction actionWithTitle:@"Huỷ" style:UIAlertActionStyleCancel handler:nil]];
            [a addAction:[UIAlertAction actionWithTitle:@"Lưu" style:UIAlertActionStyleDefault handler:^(UIAlertAction *y) {
                NSString *n = a.textFields.firstObject.text;
                if (n.length) [self runClone:src newID:clone.bundleID name:n];
            }]];
            [self presentViewController:a animated:YES completion:nil];
        }]];
    }
    [s addAction:[UIAlertAction actionWithTitle:@"Xoá bản nhân bản" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *x) {
        [self confirmDelete:clone];
    }]];
    [s addAction:[UIAlertAction actionWithTitle:@"Huỷ" style:UIAlertActionStyleCancel handler:nil]];
    s.popoverPresentationController.sourceView = v;
    [self presentViewController:s animated:YES completion:nil];
}

- (void)confirmDelete:(HCApp *)clone {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"Xoá %@?", clone.name]
        message:@"Bản nhân bản và toàn bộ dữ liệu của nó sẽ bị xoá vĩnh viễn. App gốc không bị ảnh hưởng."
        preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"Huỷ" style:UIAlertActionStyleCancel handler:nil]];
    [a addAction:[UIAlertAction actionWithTitle:@"Xoá" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *x) {
        [self showHUD:@"Đang xoá…" message:clone.name];
        [HCShared runHelper:@[@"uninstall", clone.bundleID] progress:nil done:^(BOOL ok, NSString *err) {
            [self.hud dismissViewControllerAnimated:YES completion:^{
                [self reload];
                if (!ok) [self alert:@"Lỗi" message:err];
            }];
        }];
    }]];
    [self presentViewController:a animated:YES completion:nil];
}

#pragma mark - UI helpers

- (void)showHUD:(NSString *)title message:(NSString *)msg {
    self.hud = [UIAlertController alertControllerWithTitle:title message:msg preferredStyle:UIAlertControllerStyleAlert];
    [self presentViewController:self.hud animated:YES completion:nil];
}

- (void)alert:(NSString *)title message:(NSString *)msg {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:title message:msg preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}

@end
