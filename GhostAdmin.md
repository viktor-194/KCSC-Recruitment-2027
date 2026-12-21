# GhostAdmin
## Recon
- Bài này cho sẵn tài khoản để login vào với vai trò là guest.
- Khi login vào có 2 mục là `preview` và `restore` backup.
- Ở phần `restore backups` cần phải có quyền admin để restore.
```php
$rawQuery = $_SERVER['QUERY_STRING'] ?? '';

$wafError = waf_error($rawQuery);
if ($wafError !== null) {
    show_error('WAF', 'Yêu cầu bị chặn', $wafError);
}

parse_str($rawQuery, $params);
$action = $params['action'] ?? 'preview';
$mode = $params['restore_mode'] ?? 'preview';

$sessionAdmin = (($_SESSION['role'] ?? 'guest') === 'admin');
$legacyAdmin = ($mode === 'admin');
$canRestore = $sessionAdmin || $legacyAdmin;

if ($action === 'restore' && !$canRestore) {
    show_error('Phân quyền', 'Không đủ quyền', 'Chỉ admin mới được sử dụng chức năng này.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!$canRestore) {
        show_error('Phân quyền', 'Không đủ quyền', 'Chỉ admin mới được sử dụng chức năng này.');
    }
```
- Để có quyền admin thì `acction` không được bằng `restore` và `canRestore` phải là `true`.
- Để `canRestore=true` thì phải có ít nhất 1 trong 2 `sessionAdmin` hoặc `legacyAdmin` `true`.
- `sessionAdmin` không thẻ `true` vì `$_SESSION['role']` luôn là guest (không còn chỗ nào gán role là admin và cũng không thể chủ động thay role trực tiếp qua session) nên điều kiện sai -> false.
- Để `legacyAdmin=true` thì `mode` phải bằng `admin` được lấy từ tham số `restore_mode` trên query string.
- Query string được đưa vào `waf_error` để kiểm tra.
```php
<?php

/**
 * Legacy WAF rule: the admin restore mode must never be sent directly.
 * It checks the raw parameter name, before PHP normalizes it.
 */
function waf_error(string $rawQuery): ?string
{
    if (strlen($rawQuery) > 1024) {
        return 'Dài thí, WAF chặn nha!';
    }

    $seen = 0;

    foreach (explode('&', $rawQuery) as $part) {
        if ($part === '') {
            continue;
        }

        [$key, $value] = array_pad(explode('=', $part, 2), 2, '');
        $key = rawurldecode($key);
        $value = rawurldecode($value);

        if ($key === 'restore mode') {
            $seen++;

            if ($value === 'admin') {
                return 'Nice try! Nhưng không qua được tôi đâu, có lẽ vậy...';
            }
        }
    }

    if ($seen > 1) {
        return 'Định dùng HPP để qua mặt tôi saooo, WAF chặn nha!';
    }

    return null;
}
```
- Hàm này tách query string thành các part, ví dụ: acction=abc&restore_mode=admin, nó sẽ tách thành acction=abc và restore_mode=admin rồi gán cho part bằng foreach.
- Dòng `array_pad(explode('=', $part, 2), 2, '');` sẽ tách value trong part thành các cặp key-value; `explode`-tách thành 2 phần dựa trên dấu `=` rồi `array_pad` sẽ tạo 1 mảng 2 phần tử từ kết quả của `explode`.
- Sau khi tách ra hàm kiểm tra key có là `restore_mode` không, nếu là `restore_mode` nó sẽ kiểm tra tiếp value có là `admin` không.
- Hàm này sẽ trả về !=null khi value của key `restore_mode` là `admin` và `seen` > 1 (restore_mode xuất hiện 2 lần với vai trò là tham số trên query string).
- Sau khi truy cập được `restore backups` thì nó nhận 1 base64 
