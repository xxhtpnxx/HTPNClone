# HTPNClone

Ứng dụng nhân bản app cho iOS jailbreak (rootless, Dopamine). Tạo bản sao độc lập của một app (icon riêng, chạy song song), dữ liệu và tài khoản tách biệt với app gốc.

## Tính năng

- Nhân bản app bất kỳ: giải mã FairPlay ngay trên máy, đổi Bundle ID, ký lại và cài qua AppSync.
- Giải mã từ bộ nhớ app đang chạy (như TrollDecrypt), xử lý được cả app có mã hoá lệch trang.
- Tách dữ liệu: đổi tên nhóm Keychain / App Group và cấp IDFV riêng cho mỗi bản clone (tweak `HTPNCloneIsolate`, chỉ nạp vào bản clone).
- Quản lý bản clone: mở, clone lại khi app gốc cập nhật, đổi tên, xoá.

## Yêu cầu

- iOS 15–16 jailbreak rootless (Dopamine).
- `AppSync Unified` và `ldid` (cài từ Sileo).

## Build

```sh
export THEOS=/path/to/theos
make package FINALPACKAGE=1
```

## Lưu ý

- Bản clone thường không nhận được thông báo đẩy.
- Dùng trên máy và tài khoản của chính bạn. Không dùng để qua mặt cơ chế chống tài khoản ảo của nền tảng.
