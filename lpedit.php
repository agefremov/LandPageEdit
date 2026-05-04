<?php
/**
 * LandPageEdit — Однопользовательская CMS для редактирования статических сайтов
 * Один PHP файл
 */

define('SITE_ROOT', './');
define('ADMIN_USER', 'admin');
// SHA-256 хэш пароля (по умолчанию: lpedit). Для смены/сброса: php -r "echo hash('sha256','пароль');"
define('ADMIN_PASS_HASH', '9b2a5f911e2caa06873f9cbdc847038fbd7ce0b547f79fd3826c38bc2355fb6d');
define('SESSION_LIFETIME', 3600);
define('MAX_LOGIN_ATTEMPTS', 5);
define('LOGIN_LOCKOUT_TIME', 300);
define('MAX_UPLOAD_SIZE', 10485760);
define('SETTINGS_FILE', '.cms_settings.json');
define('DEFAULT_EXTENSIONS', 'html,htm,css,js,php,txt,json,xml,md,svg,jpg,jpeg,png,gif,ico,woff,woff2,ttf,eot,map,pdf,zip,webp,webmanifest,htaccess,env,log,yml,yaml');

error_reporting(E_ALL & ~E_NOTICE);
ini_set('display_errors', 0);
ini_set('log_errors', 1);
ini_set('session.cookie_httponly', 1);
ini_set('session.cookie_samesite', 'Strict');
session_start();

header('X-Frame-Options: SAMEORIGIN');
header('X-Content-Type-Options: nosniff');
header('X-XSS-Protection: 1; mode=block');
header('Referrer-Policy: strict-origin-when-cross-origin');
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;");

$settings = loadSettings();

function loadSettings() {
    if (file_exists(SETTINGS_FILE)) {
        $d = @json_decode(file_get_contents(SETTINGS_FILE), true);
        return is_array($d) ? $d : [];
    }
    return [];
}

function saveSettingsData($d) {
    return @file_put_contents(SETTINGS_FILE, json_encode($d, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE)) !== false;
}

function sanitizePath($p) {
    $p = str_replace("\0", '', $p);
    $p = str_replace('\\', '/', $p);
    $parts = explode('/', $p);
    $safe = [];
    foreach ($parts as $pt) {
        if ($pt === '..' || $pt === '.') continue;
        if ($pt !== '') $safe[] = $pt;
    }
    return implode('/', $safe);
}

function getFullPath($rel) {
    $safe = sanitizePath($rel);
    $full = rtrim(SITE_ROOT, '/') . '/' . $safe;
    $real = realpath(dirname($full));
    $root = realpath(SITE_ROOT);
    if ($real === false || $root === false) return false;
    if (strpos($real . '/', $root . '/') !== 0 && $real !== $root) return false;
    return $full;
}

function isLoggedIn() {
    if (!isset($_SESSION['cms_user'])) return false;
    if (isset($_SESSION['cms_last_activity']) && (time() - $_SESSION['cms_last_activity']) > SESSION_LIFETIME) {
        session_destroy();
        return false;
    }
    $_SESSION['cms_last_activity'] = time();
    return true;
}

function checkAuth() {
    if (!isLoggedIn()) jsonError('Необходима авторизация', 401);
}

function generateCSRF() {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function validateCSRF($t) {
    return !empty($_SESSION['csrf_token']) && !empty($t) && hash_equals($_SESSION['csrf_token'], $t);
}

function jsonSuccess($d = []) {
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(array_merge(['success' => true], $d), JSON_UNESCAPED_UNICODE);
    exit;
}

function jsonError($msg, $code = 400) {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['success' => false, 'error' => $msg], JSON_UNESCAPED_UNICODE);
    exit;
}

function getAllowedExts() {
    global $settings;
    if (!empty($settings['allowed_extensions'])) {
        return array_map('trim', explode(',', $settings['allowed_extensions']));
    }
    return array_map('trim', explode(',', DEFAULT_EXTENSIONS));
}

function isAllowedExt($f) {
    $ext = strtolower(pathinfo($f, PATHINFO_EXTENSION));
    $allowed = getAllowedExts();
    if (empty($ext) && in_array('*', $allowed)) return true;
    return in_array($ext, $allowed);
}

function fmtSize($b) {
    if ($b >= 1073741824) return round($b / 1073741824, 2) . ' ГБ';
    if ($b >= 1048576) return round($b / 1048576, 2) . ' МБ';
    if ($b >= 1024) return round($b / 1024, 2) . ' КБ';
    return $b . ' Б';
}

function isTextFile($f) {
    $ext = strtolower(pathinfo($f, PATHINFO_EXTENSION));
    return in_array($ext, ['html','htm','css','js','php','txt','json','xml','md','svg','webmanifest','htaccess','env','log','yml','yaml','toml','ini','conf','sh','sql','gitignore']);
}

function isImageFile($f) {
    $ext = strtolower(pathinfo($f, PATHINFO_EXTENSION));
    return in_array($ext, ['jpg','jpeg','png','gif','svg','webp','ico','bmp']);
}

function checkLoginAttempts() {
    if (!isset($_SESSION['login_attempts'])) {
        $_SESSION['login_attempts'] = 0;
        $_SESSION['login_last'] = 0;
    }
    if ($_SESSION['login_attempts'] >= MAX_LOGIN_ATTEMPTS) {
        if (time() - $_SESSION['login_last'] < LOGIN_LOCKOUT_TIME) {
            $rem = LOGIN_LOCKOUT_TIME - (time() - $_SESSION['login_last']);
            jsonError("Слишком много попыток. Подождите {$rem} сек.", 429);
        }
        $_SESSION['login_attempts'] = 0;
    }
}

function recordAttempt() {
    if (!isset($_SESSION['login_attempts'])) $_SESSION['login_attempts'] = 0;
    $_SESSION['login_attempts']++;
    $_SESSION['login_last'] = time();
}

function resetAttempts() {
    $_SESSION['login_attempts'] = 0;
    $_SESSION['login_last'] = 0;
}

// ==================== API ====================

if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['action']) && $_GET['action'] === 'get_image') {
    session_start();
    if (!isLoggedIn()) { http_response_code(403); exit; }
    $path = $_GET['path'] ?? '';
    if ($path === '') { http_response_code(400); exit; }
    $full = getFullPath($path);
    if ($full === false || !file_exists($full) || is_dir($full)) { http_response_code(404); exit; }
    $ext = strtolower(pathinfo($full, PATHINFO_EXTENSION));
    $mimes = ['jpg'=>'image/jpeg','jpeg'=>'image/jpeg','png'=>'image/png','gif'=>'image/gif',
              'svg'=>'image/svg+xml','webp'=>'image/webp','ico'=>'image/x-icon','bmp'=>'image/bmp'];
    if (!isset($mimes[$ext])) { http_response_code(403); exit; }
    header('Content-Type: ' . $mimes[$ext]);
    header('Content-Length: ' . filesize($full));
    header('Cache-Control: no-store');
    readfile($full);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    $act = $_POST['action'];

    if ($act === 'login') { handleLogin(); }

    checkAuth();
    if (!validateCSRF($_POST['csrf_token'] ?? '')) {
        jsonError('Ошибка CSRF-токена. Обновите страницу.', 403);
    }

    switch ($act) {
        case 'logout': handleLogout(); break;
        case 'list': handleList(); break;
        case 'read': handleRead(); break;
        case 'save': handleSave(); break;
        case 'create_file': handleCreateFile(); break;
        case 'create_dir': handleCreateDir(); break;
        case 'delete': handleDelete(); break;
        case 'rename': handleRename(); break;
        case 'upload': handleUpload(); break;
        case 'info': handleInfo(); break;
        case 'get_settings': handleGetSettings(); break;
        case 'save_settings': handleSaveSettings(); break;
        case 'change_password': handleChangePassword(); break;
        case 'save_image': handleSaveImage(); break;
        default: jsonError('Неизвестное действие');
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['action']) && $_GET['action'] === 'check_auth') {
    jsonSuccess(['logged_in' => isLoggedIn(), 'csrf_token' => isLoggedIn() ? generateCSRF() : null]);
}

function handleLogin() {
    checkLoginAttempts();
    $u = $_POST['username'] ?? '';
    $p = $_POST['password'] ?? '';
    if (empty($u) || empty($p)) { recordAttempt(); jsonError('Введите логин и пароль'); }
    if ($u === ADMIN_USER && hash('sha256', $p) === ADMIN_PASS_HASH) {
        session_regenerate_id(true);
        $_SESSION['cms_user'] = $u;
        $_SESSION['cms_last_activity'] = time();
        resetAttempts();
        generateCSRF();
        jsonSuccess(['csrf_token' => $_SESSION['csrf_token']]);
    } else {
        recordAttempt();
        jsonError('Неверный логин или пароль');
    }
}

function handleLogout() { session_destroy(); jsonSuccess(); }

function handleList() {
    $path = $_POST['path'] ?? '';
    $full = getFullPath($path);
    if ($full === false || !is_dir($full)) jsonError('Директория не найдена');

    $items = [];
    $entries = @scandir($full);
    if ($entries === false) jsonError('Не удалось прочитать директорию');

    $showHidden = !empty($GLOBALS['settings']['show_hidden_files']);
    foreach ($entries as $e) {
        if ($e === '.') continue;
        if (!$showHidden && $e[0] === '.') continue;
        $ip = $full . '/' . $e;
        $rp = ($path ? $path . '/' : '') . $e;
        $isDir = is_dir($ip);
        $items[] = [
            'name' => $e, 'path' => $rp, 'is_dir' => $isDir,
            'size' => $isDir ? null : @filesize($ip),
            'size_formatted' => $isDir ? null : fmtSize(@filesize($ip)),
            'modified' => date('d.m.Y H:i', @filemtime($ip)),
            'ext' => $isDir ? null : strtolower(pathinfo($e, PATHINFO_EXTENSION)),
            'is_text' => !$isDir && isTextFile($e),
            'is_image' => !$isDir && isImageFile($e),
        ];
    }
    usort($items, function($a, $b) {
        if ($a['is_dir'] && !$b['is_dir']) return -1;
        if (!$a['is_dir'] && $b['is_dir']) return 1;
        return strcasecmp($a['name'], $b['name']);
    });
    jsonSuccess(['items' => $items, 'path' => $path]);
}

function handleRead() {
    $path = $_POST['path'] ?? '';
    $full = getFullPath($path);
    if ($full === false || !file_exists($full)) jsonError('Файл не найден');
    if (!is_file($full)) jsonError('Это не файл');
    if (!is_readable($full)) jsonError('Нет прав для чтения');
    $content = @file_get_contents($full);
    if ($content === false) jsonError('Не удалось прочитать файл');
    $sz = @filesize($full);
    jsonSuccess([
        'content' => $content,
        'size' => $sz, 'size_formatted' => fmtSize($sz),
        'modified' => date('d.m.Y H:i:s', @filemtime($full)),
        'is_text' => isTextFile($path), 'is_image' => isImageFile($path),
        'ext' => strtolower(pathinfo($path, PATHINFO_EXTENSION)),
    ]);
}

function handleSave() {
    $path = $_POST['path'] ?? '';
    $content = $_POST['content'] ?? '';
    $full = getFullPath($path);
    if ($full === false) jsonError('Недопустимый путь');
    if (file_exists($full) && !is_writable($full)) jsonError('Нет прав для записи');
    $dir = dirname($full);
    if (!is_dir($dir)) jsonError('Родительская директория не существует');
    if (file_exists($full)) @copy($full, $full . '.' . date('dmY_His'));
    $r = @file_put_contents($full, $content);
    if ($r === false) jsonError('Не удалось сохранить файл');
    $sz = @filesize($full);
    jsonSuccess(['size' => $sz, 'size_formatted' => fmtSize($sz)]);
}

function handleCreateFile() {
    $path = $_POST['path'] ?? '';
    $full = getFullPath($path);
    if ($full === false) jsonError('Недопустимый путь');
    if (!isAllowedExt(basename($full))) jsonError('Расширение не разрешено');
    if (file_exists($full)) jsonError('Файл уже существует');
    if (!is_dir(dirname($full))) jsonError('Родительская директория не существует');
    if (@file_put_contents($full, '') === false) jsonError('Не удалось создать файл');
    jsonSuccess(['path' => $path]);
}

function handleCreateDir() {
    $path = $_POST['path'] ?? '';
    $full = getFullPath($path);
    if ($full === false) jsonError('Недопустимый путь');
    if (file_exists($full)) jsonError('Директория уже существует');
    if (!@mkdir($full, 0755, true)) jsonError('Не удалось создать директорию');
    jsonSuccess(['path' => $path]);
}

function handleDelete() {
    $path = $_POST['path'] ?? '';
    $full = getFullPath($path);
    if ($full === false || !file_exists($full)) jsonError('Путь не найден');
    if (realpath($full) === realpath(SITE_ROOT)) jsonError('Нельзя удалить корень');
    if (is_dir($full)) {
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($full, RecursiveDirectoryIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($it as $f) { $f->isDir() ? @rmdir($f->getRealPath()) : @unlink($f->getRealPath()); }
        if (!@rmdir($full)) jsonError('Не удалось удалить директорию');
    } else {
        if (!@unlink($full)) jsonError('Не удалось удалить файл');
    }
    jsonSuccess();
}

function handleRename() {
    $path = $_POST['path'] ?? '';
    $newName = $_POST['new_name'] ?? '';
    $full = getFullPath($path);
    if ($full === false || !file_exists($full)) jsonError('Путь не найден');
    if (empty($newName) || preg_match('/[\/\\\\:*?"<>|]/', $newName)) jsonError('Недопустимое имя');
    if (!is_dir($full) && !isAllowedExt($newName)) jsonError('Расширение не разрешено');
    $newPath = dirname($full) . '/' . $newName;
    if (file_exists($newPath)) jsonError('Имя уже занято');
    if (!@rename($full, $newPath)) jsonError('Не удалось переименовать');
    $parentDir = dirname($path);
    $newRelPath = ($parentDir && $parentDir !== '.' ? $parentDir . '/' : '') . $newName;
    jsonSuccess(['new_path' => $newRelPath]);
}

function handleUpload() {
    $path = $_POST['path'] ?? '';
    $fullDir = getFullPath($path);
    if ($fullDir === false || !is_dir($fullDir)) jsonError('Директория не найдена');
    if (!isset($_FILES['files'])) jsonError('Файлы не загружены');
    $uploaded = []; $errors = [];
    $files = $_FILES['files'];
    $count = is_array($files['name']) ? count($files['name']) : 1;
    for ($i = 0; $i < $count; $i++) {
        $name = is_array($files['name']) ? $files['name'][$i] : $files['name'];
        $tmp = is_array($files['tmp_name']) ? $files['tmp_name'][$i] : $files['tmp_name'];
        $size = is_array($files['size']) ? $files['size'][$i] : $files['size'];
        $err = is_array($files['error']) ? $files['error'][$i] : $files['error'];
        if ($err !== UPLOAD_ERR_OK) { $errors[] = "$name: ошибка загрузки"; continue; }
        if ($size > MAX_UPLOAD_SIZE) { $errors[] = "$name: слишком большой"; continue; }
        if (!isAllowedExt($name)) { $errors[] = "$name: расширение не разрешено"; continue; }
        $dest = $fullDir . '/' . basename($name);
        if (@move_uploaded_file($tmp, $dest)) { $uploaded[] = $name; }
        else { $errors[] = "$name: не удалось сохранить"; }
    }
    jsonSuccess(['uploaded' => $uploaded, 'errors' => $errors]);
}

function handleInfo() {
    $path = $_POST['path'] ?? '';
    $full = getFullPath($path);
    if ($full === false || !file_exists($full)) jsonError('Путь не найден');
    $stat = @stat($full);
    $isDir = is_dir($full);
    $info = [
        'name' => basename($full), 'path' => $path, 'is_dir' => $isDir,
        'size' => $isDir ? '-' : @filesize($full),
        'size_formatted' => $isDir ? '-' : fmtSize(@filesize($full)),
        'modified' => date('d.m.Y H:i:s', @filemtime($full)),
        'created' => date('d.m.Y H:i:s', $stat['ctime'] ?? 0),
        'permissions' => substr(sprintf('%o', @fileperms($full)), -4),
        'ext' => $isDir ? null : strtolower(pathinfo($path, PATHINFO_EXTENSION)),
    ];
    if ($isDir) {
        $c = 0;
        try {
            $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($full, RecursiveDirectoryIterator::SKIP_DOTS));
            foreach ($it as $f) $c++;
        } catch (Exception $e) {}
        $info['file_count'] = $c;
    }
    jsonSuccess(['info' => $info]);
}

function handleGetSettings() {
    $defaults = [
        'editor_theme' => 'dark', 'editor_font_size' => 13,
        'default_editor_mode' => 'source', 'show_hidden_files' => false,
        'auto_save_interval' => 0, 'allowed_extensions' => DEFAULT_EXTENSIONS,
        'sidebar_width' => 260,
    ];
    jsonSuccess(['settings' => array_merge($defaults, $GLOBALS['settings'])]);
}

function handleSaveSettings() {
    $ns = json_decode($_POST['settings'] ?? '{}', true);
    if (!is_array($ns)) jsonError('Неверный формат');
    $ok = ['editor_theme','editor_font_size','default_editor_mode','show_hidden_files','auto_save_interval','allowed_extensions','sidebar_width'];
    $f = [];
    foreach ($ok as $k) if (isset($ns[$k])) $f[$k] = $ns[$k];
    if (saveSettingsData($f)) { $GLOBALS['settings'] = $f; jsonSuccess(); }
    else jsonError('Не удалось сохранить настройки');
}

function handleSaveImage() {
    $path = $_POST['path'] ?? '';
    $data = $_POST['data'] ?? '';
    $full = getFullPath($path);
    if ($full === false) jsonError('Недопустимый путь');
    if (file_exists($full) && !is_writable($full)) jsonError('Нет прав для записи');
    if (empty($data)) jsonError('Нет данных изображения');
    if (!preg_match('#^data:image/(png|jpeg|webp);base64,#', $data, $m)) jsonError('Неверный формат данных');
    $b64 = substr($data, strpos($data, ',') + 1);
    $bin = base64_decode($b64);
    if ($bin === false) jsonError('Ошибка декодирования');
    $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
    $typeMap = ['jpg'=>'jpeg','jpeg'=>'jpeg','png'=>'png','webp'=>'webp','gif'=>'png','svg'=>'png','bmp'=>'png','ico'=>'png'];
    $expected = $typeMap[$ext] ?? 'png';
    $actual = $m[1];
    if ($actual !== $expected) {
        $newExt = $actual === 'jpeg' ? 'jpg' : $actual;
        $newPath = preg_replace('/\.' . preg_quote($ext, '/') . '$/i', '.' . $newExt, $path);
        $newFull = getFullPath($newPath);
        if ($newFull === false) jsonError('Недопустимый новый путь');
        if (file_exists($full)) @copy($full, $full . '.' . date('dmY_His'));
        $r = @file_put_contents($newFull, $bin);
        if ($r === false) jsonError('Не удалось сохранить');
        $sz = @filesize($newFull);
        jsonSuccess(['size' => $sz, 'size_formatted' => fmtSize($sz), 'new_path' => $newPath, 'format_changed' => true]);
    }
    if (file_exists($full)) @copy($full, $full . '.' . date('dmY_His'));
    $r = @file_put_contents($full, $bin);
    if ($r === false) jsonError('Не удалось сохранить');
    $sz = @filesize($full);
    jsonSuccess(['size' => $sz, 'size_formatted' => fmtSize($sz)]);
}

function handleChangePassword() {
    $cur = $_POST['current_password'] ?? '';
    $new = $_POST['new_password'] ?? '';
    if (empty($cur) || empty($new)) jsonError('Заполните все поля');
    if (hash('sha256', $cur) !== ADMIN_PASS_HASH) jsonError('Неверный текущий пароль');
    if (strlen($new) < 6) jsonError('Пароль минимум 6 символов');
    $hash = hash('sha256', $new);
    $file = __FILE__;
    $content = file_get_contents($file);
    $content = str_replace(hash('sha256', $cur), $hash, $content);
    if (@file_put_contents($file, $content) !== false) jsonSuccess();
    else jsonError('Не удалось обновить пароль');
}

// ==================== HTML ====================
?>
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>LandPage Edit</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>📝</text></svg>">
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
    --primary:#4a6fa5;--primary-h:#3a5a8c;--primary-l:#e8eef6;
    --danger:#d9534f;--danger-h:#c9302c;--success:#5cb85c;--warn:#f0ad4e;
    --bg:#f5f6fa;--surface:#fff;--surface-h:#f0f2f8;
    --text:#2c3e50;--text-l:#6c7a89;--text-m:#9ba4b0;
    --border:#dde1e8;--border-l:#ebeef3;
    --side-bg:#1e2a3a;--side-tx:#c8d6e5;--side-hv:#2a3a4e;--side-ac:#34495e;
    --head-bg:#2c3e50;--head-tx:#ecf0f1;
    --ed-bg:#1e1e2e;--ed-tx:#cdd6f4;--ed-gt:#313244;--ed-ln:#45475a;
    --hl-kw:#cba6f7;--hl-st:#a6e3a1;--hl-cm:#6c7086;--hl-tg:#f38ba8;
    --hl-at:#fab387;--hl-nm:#fab387;--hl-fn:#89b4fa;--hl-op:#89dceb;
    --r:6px;--rl:10px;--sh:0 2px 8px rgba(0,0,0,.08);--shl:0 4px 20px rgba(0,0,0,.12);
    --tr:all .2s ease;
    --side-w:260px;--head-h:50px;
}
html,body{height:100%;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;font-size:14px;color:var(--text);background:var(--bg)}
a{color:var(--primary);text-decoration:none}
button{cursor:pointer;font-family:inherit;font-size:inherit}
input,textarea,select{font-family:inherit;font-size:inherit}

/* Auth */
.auth-ov{display:flex;align-items:center;justify-content:center;min-height:100vh;background:linear-gradient(135deg,#1e2a3a,#2c3e50 50%,#1e2a3a)}
.auth-card{background:var(--surface);border-radius:var(--rl);box-shadow:var(--shl);padding:40px;width:100%;max-width:380px}
.auth-card h1{text-align:center;margin-bottom:8px;font-size:24px}
.auth-card .sub{text-align:center;color:var(--text-l);margin-bottom:24px;font-size:13px}
.auth-card .logo{text-align:center;font-size:40px;margin-bottom:12px}
.fg{margin-bottom:16px}
.fg label{display:block;margin-bottom:5px;font-weight:500;font-size:13px;color:var(--text-l)}
.fg input{width:100%;padding:10px 12px;border:1px solid var(--border);border-radius:var(--r);outline:none;transition:var(--tr)}
.fg input:focus{border-color:var(--primary);box-shadow:0 0 0 3px var(--primary-l)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:10px 18px;border:none;border-radius:var(--r);font-weight:500;transition:var(--tr);font-size:14px}
.btn-p{background:var(--primary);color:#fff}.btn-p:hover{background:var(--primary-h)}
.btn-d{background:var(--danger);color:#fff}.btn-d:hover{background:var(--danger-h)}
.btn-g{background:transparent;color:var(--text-l);border:1px solid var(--border)}.btn-g:hover{background:var(--surface-h);color:var(--text)}
.btn-blk{width:100%}
.btn-sm{padding:6px 12px;font-size:12px}
.btn-i{width:34px;height:34px;padding:0;border-radius:var(--r);background:transparent;color:var(--text-l);border:none;display:inline-flex;align-items:center;justify-content:center}.btn-i:hover{background:var(--surface-h);color:var(--text)}

/* Layout */
.app{display:none;height:100vh;overflow:hidden}.app.on{display:flex;flex-direction:column}
.hdr{display:flex;align-items:center;height:var(--head-h);background:var(--head-bg);color:var(--head-tx);padding:0 16px;gap:12px;flex-shrink:0;z-index:100}
.hdr .logo{font-weight:700;font-size:16px;white-space:nowrap}.hdr .logo span{color:var(--warn)}
.hdr-nav{display:flex;gap:4px;margin-left:20px}
.hdr-nav button{padding:6px 14px;border:none;background:transparent;color:rgba(255,255,255,.7);border-radius:var(--r);font-size:13px;transition:var(--tr)}
.hdr-nav button:hover{background:rgba(255,255,255,.1);color:#fff}
.hdr-nav button.on{background:rgba(255,255,255,.15);color:#fff}
.hdr-sp{flex:1}
.hdr-u{display:flex;align-items:center;gap:8px;font-size:13px}
.hdr-u button{padding:5px 10px;border:1px solid rgba(255,255,255,.3);background:transparent;color:rgba(255,255,255,.8);border-radius:var(--r);font-size:12px;transition:var(--tr)}.hdr-u button:hover{background:rgba(255,255,255,.1);color:#fff}
.mn{display:flex;flex:1;overflow:hidden}

/* Sidebar */
.side{width:var(--side-w);background:var(--side-bg);color:var(--side-tx);display:flex;flex-direction:column;flex-shrink:0;overflow:hidden;transition:width .3s}
.side.hide{width:0;min-width:0;padding:0;overflow:hidden}
.side-hd{padding:12px 14px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid rgba(255,255,255,.08);flex-shrink:0}
.side-hd h3{font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;opacity:.7}
.side-acts{display:flex;gap:4px}
.side-acts button{width:26px;height:26px;border:none;background:rgba(255,255,255,.08);color:var(--side-tx);border-radius:4px;font-size:14px;display:flex;align-items:center;justify-content:center;transition:var(--tr)}.side-acts button:hover{background:rgba(255,255,255,.15)}
.side-tree{flex:1;overflow:auto;padding:8px 0}
.side-tree::-webkit-scrollbar{width:6px}.side-tree::-webkit-scrollbar-thumb{background:rgba(255,255,255,.15);border-radius:3px}
.ti{display:flex;align-items:center;padding:5px 14px;cursor:pointer;transition:var(--tr);font-size:13px;gap:6px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ti:hover{background:var(--side-hv)}.ti.on{background:var(--side-ac)}
.ti .ic{width:18px;text-align:center;flex-shrink:0;font-size:14px}
.ti .nm{overflow:hidden;text-overflow:ellipsis}
.tfc{display:none}.tfc.open{display:block}
.tfc.open{display:block;border-left:1px solid rgba(255,255,255,.5);margin-left:5px}
.empty-d{padding:20px;text-align:center;color:var(--side-tx);opacity:.5;font-size:12px}

/* Content */
.ct{flex:1;display:flex;flex-direction:column;overflow:hidden;min-width:0;min-height:0}

/* Toolbar */
.tb{display:flex;align-items:center;padding:6px 12px;background:var(--surface);border-bottom:1px solid var(--border);gap:4px;flex-shrink:0;flex-wrap:wrap}
.tb-g{display:flex;align-items:center;gap:2px;padding:0 4px}
.tb-g+.tb-g{border-left:1px solid var(--border-l);padding-left:8px}
.tb button,.tb select{padding:5px 8px;border:1px solid transparent;background:transparent;color:var(--text-l);border-radius:4px;font-size:13px;transition:var(--tr)}
.tb button:hover,.tb select:hover{background:var(--surface-h);color:var(--text)}
.tb button.on{background:var(--primary-l);color:var(--primary);border-color:var(--primary)}
.tb .tb-t{flex:1;text-align:center;font-weight:500;color:var(--text);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;padding:0 8px}

/* Tabs */
.tabs{display:flex;align-items:center;background:var(--bg);border-bottom:1px solid var(--border);padding:0 8px;gap:2px;flex-shrink:0;overflow-x:auto}
.tab{padding:8px 16px;cursor:pointer;font-size:13px;border:none;background:transparent;color:var(--text-l);border-bottom:2px solid transparent;transition:var(--tr);white-space:nowrap;display:flex;align-items:center;gap:6px}
.tab:hover{color:var(--text);background:var(--surface-h)}
.tab.on{color:var(--primary);border-bottom-color:var(--primary);background:var(--surface)}
.tab .tx{width:16px;height:16px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:11px;opacity:.5;transition:var(--tr)}.tab .tx:hover{opacity:1;background:var(--danger);color:#fff}

/* Source editor */
.sed{display:none;position:absolute;inset:0;background:var(--ed-bg)}
.sed.on{display:flex}
.ln{position:absolute;top:0;bottom:0;left:0;width:50px;padding:10px 8px 10px 12px;text-align:right;color:var(--ed-ln);font-family:'Cascadia Code','Fira Code','JetBrains Mono','Consolas',monospace;font-size:13px;line-height:1.6;user-select:none;overflow-y:auto;background:rgba(0,0,0,.15)}
.ew{position:absolute;top:0;bottom:0;left:50px;right:0;overflow:hidden}
.eh{position:absolute;top:0;bottom:0;left:0;right:0;padding:10px 12px;margin:0;border:none;font-family:'Cascadia Code','Fira Code','JetBrains Mono','Consolas',monospace;font-size:13px;line-height:1.6;white-space:pre;word-wrap:normal;overflow:auto;tab-size:4;color:var(--ed-tx);pointer-events:none;z-index:1;background:transparent}
.eta{position:absolute;top:0;bottom:0;left:0;right:0;padding:10px 12px;margin:0;border:none;font-family:'Cascadia Code','Fira Code','JetBrains Mono','Consolas',monospace;font-size:13px;line-height:1.6;white-space:pre;word-wrap:normal;overflow:auto;tab-size:4;color:transparent;caret-color:var(--ed-tx);background:transparent;background-color:transparent;z-index:2;resize:none;outline:none;-webkit-text-fill-color:transparent}
.eta::selection{background:rgba(137,180,250,.3);-webkit-text-fill-color:var(--ed-tx)}

/* Visual editor */
.ved{display:none;position:absolute;inset:0;background:#fff;overflow:auto}
.ved.on{display:block}
.ved-c{min-height:100%;padding:20px;outline:none;font-size:15px;line-height:1.7}

/* Image editor */
.imgp{display:none;position:absolute;inset:0;background:var(--bg);flex-direction:column;overflow:hidden}
.imgp.on{display:flex}
.img-tb{display:flex;align-items:center;padding:6px 12px;background:var(--surface);border-bottom:1px solid var(--border);gap:4px;flex-shrink:0;flex-wrap:wrap}
.img-tb-g{display:flex;align-items:center;gap:2px;padding:0 4px}
.img-tb-g+.img-tb-g{border-left:1px solid var(--border-l);padding-left:8px}
.img-tb button{padding:5px 10px;border:1px solid transparent;background:transparent;color:var(--text-l);border-radius:4px;font-size:13px;transition:var(--tr);cursor:pointer}
.img-tb button:hover{background:var(--surface-h);color:var(--text)}
.img-tb button.on{background:var(--primary-l);color:var(--primary);border-color:var(--primary)}
.img-tb-save{background:var(--primary)!important;color:#fff!important;border-color:var(--primary)!important}
.img-tb-save:hover{background:var(--primary-h)!important}
.img-tb-info{margin-left:auto;font-size:12px;color:var(--text-m)}
.img-ed{flex:1;overflow:auto;display:flex;align-items:center;justify-content:center;position:relative;background:repeating-conic-gradient(#e0e0e0 0% 25%,#fff 0% 50%) 50%/16px 16px}
.img-ed canvas{max-width:100%;max-height:100%;display:block;box-shadow:var(--sh)}
.crop-ov{position:absolute;inset:0;background:rgba(0,0,0,.45);z-index:5;cursor:crosshair}
.crop-sel{position:absolute;border:2px dashed #fff;box-shadow:0 0 0 9999px rgba(0,0,0,.4);z-index:6;pointer-events:none;display:none;background:repeating-linear-gradient(0deg,transparent,transparent 32.7%,rgba(255,255,255,.25) 32.7%,rgba(255,255,255,.25) 34%,transparent 34%),repeating-linear-gradient(90deg,transparent,transparent 32.7%,rgba(255,255,255,.25) 32.7%,rgba(255,255,255,.25) 34%,transparent 34%)}
.crop-sel.vis{display:block;pointer-events:auto}
.img-crop-bar{display:flex;align-items:center;gap:8px;padding:6px 12px;background:var(--surface);border-top:1px solid var(--border);flex-shrink:0;font-size:13px;color:var(--text-l)}

/* Welcome */
.welc{display:none;position:absolute;inset:0;align-items:center;justify-content:center;flex-direction:column;color:var(--text-m);gap:12px}
.welc.on{display:flex}

/* Status bar */
.sb{display:flex;align-items:center;padding:3px 14px;background:var(--head-bg);color:rgba(255,255,255,.7);font-size:12px;gap:16px;flex-shrink:0}
.sb .sr{margin-left:auto;display:flex;gap:16px}
.sb .mod{color:var(--warn)}

/* Modal */
.mo{display:none;position:fixed;inset:0;background:rgba(0,0,0,.4);z-index:1000;align-items:center;justify-content:center}
.mo.on{display:flex}
.md{background:var(--surface);border-radius:var(--rl);box-shadow:var(--shl);width:100%;max-width:440px;max-height:90vh;overflow:auto}
.md-h{display:flex;align-items:center;justify-content:space-between;padding:16px 20px;border-bottom:1px solid var(--border)}
.md-h h3{font-size:16px}
.md-h .cl{width:28px;height:28px;border:none;background:transparent;font-size:18px;color:var(--text-l);border-radius:var(--r);display:flex;align-items:center;justify-content:center}.md-h .cl:hover{background:var(--surface-h)}
.md-b{padding:20px}
.md-f{padding:12px 20px;border-top:1px solid var(--border);display:flex;justify-content:flex-end;gap:8px}

/* Settings */
.setp{display:none;position:absolute;inset:0;background:var(--bg);z-index:50;overflow:auto;padding:24px}
.setp.on{display:block}
.setp h2{font-size:20px;margin-bottom:20px}
.set-s{background:var(--surface);border-radius:var(--r);padding:20px;margin-bottom:16px;box-shadow:var(--sh)}
.set-s h3{font-size:15px;margin-bottom:14px;color:var(--primary)}
.set-r{display:flex;align-items:center;justify-content:space-between;padding:8px 0;border-bottom:1px solid var(--border-l)}
.set-r:last-child{border-bottom:none}
.set-r label{font-size:13px;color:var(--text)}
.set-r input[type="number"],.set-r input[type="text"],.set-r select,.set-r textarea{padding:6px 10px;border:1px solid var(--border);border-radius:var(--r);width:200px;font-size:13px}
.set-r input[type="checkbox"]{width:18px;height:18px}
.set-r textarea{width:100%;min-height:60px;margin-top:6px}

/* Context menu */
.cm{display:none;position:fixed;z-index:2000;background:var(--surface);border:1px solid var(--border);border-radius:var(--r);box-shadow:var(--shl);min-width:180px;padding:4px 0}
.cm.on{display:block}
.cm-i{display:flex;align-items:center;gap:8px;padding:8px 14px;cursor:pointer;font-size:13px;transition:var(--tr);color:var(--text)}
.cm-i:hover{background:var(--primary-l);color:var(--primary)}
.cm-i.dg{color:var(--danger)}.cm-i.dg:hover{background:#fde8e8;color:var(--danger)}
.cm-s{height:1px;background:var(--border-l);margin:4px 0}

/* Notifications */
.nots{position:fixed;top:60px;right:16px;z-index:3000;display:flex;flex-direction:column;gap:8px}
.not{padding:12px 18px;border-radius:var(--r);background:var(--surface);box-shadow:var(--shl);font-size:13px;animation:si .3s;max-width:360px;display:flex;align-items:center;gap:8px;border-left:4px solid var(--primary)}
.not.ok{border-left-color:var(--success)}.not.er{border-left-color:var(--danger)}.not.wn{border-left-color:var(--warn)}
@keyframes si{from{opacity:0;transform:translateX(40px)}to{opacity:1;transform:translateX(0)}}

/* Syntax */
.hl-keyword{color:var(--hl-kw)}.hl-string{color:var(--hl-st)}.hl-comment{color:var(--hl-cm);font-style:italic}
.hl-tag{color:var(--hl-tg)}.hl-attr{color:var(--hl-at)}.hl-number{color:var(--hl-nm)}
.hl-function{color:var(--hl-fn)}.hl-operator{color:var(--hl-op)}.hl-variable{color:var(--hl-at)}

/* Drop zone */
.dz{border:2px dashed var(--border);border-radius:var(--rl);padding:40px;text-align:center;color:var(--text-m);transition:var(--tr);cursor:pointer}
.dz:hover,.dz.dov{border-color:var(--primary);background:var(--primary-l);color:var(--primary)}
.dz .ic{font-size:36px;margin-bottom:8px}

/* Scrollbars */
.sed::-webkit-scrollbar,.eh::-webkit-scrollbar,.eta::-webkit-scrollbar{width:8px;height:8px}
.sed::-webkit-scrollbar-thumb,.eh::-webkit-scrollbar-thumb,.eta::-webkit-scrollbar-thumb{background:rgba(255,255,255,.15);border-radius:4px}

/* Responsive */
@media(max-width:768px){
    .side{position:fixed;left:0;top:var(--head-h);bottom:0;z-index:200;box-shadow:var(--shl)}
    .side.hide{width:0}
    .tb{padding:4px 8px}.tb-t{display:none}
}
@media(max-width:480px){
    .auth-card{margin:16px;padding:24px}
    .md{margin:16px;max-width:calc(100vw - 32px)}
}
/* Extedit */
.vis-sel-link { outline: 2px solid var(--primary) !important; outline-offset: 2px; border-radius: 2px; }
.vis-sel-img  { outline: 2px solid var(--primary) !important; outline-offset: 2px; }
#bUndo:disabled { opacity: .35; cursor: not-allowed; }
</style>
</head>
<body>

<!-- Auth -->
<div class="auth-ov" id="authScreen">
    <div class="auth-card">
        <div class="logo">📝</div>
        <h1>LandPage Edit</h1>
        <p class="sub">Система управления статическим сайтом</p>
        <form id="loginForm">
            <div class="fg"><label>Логин</label><input type="text" id="loginUser" autocomplete="username" required autofocus></div>
            <div class="fg"><label>Пароль</label><input type="password" id="loginPass" autocomplete="current-password" required></div>
            <div id="loginErr" style="color:var(--danger);font-size:13px;margin-bottom:12px;display:none"></div>
            <button type="submit" class="btn btn-p btn-blk">Войти</button>
        </form>
    </div>
</div>

<!-- App -->
<div class="app" id="app">
    <header class="hdr">
        <button class="btn-i" id="togSide" title="Панель файлов" style="color:rgba(255,255,255,.8)">☰</button>
        <div class="logo">LP<span>Edit</span></div>
        <nav class="hdr-nav">
            <button data-panel="files" class="on">📁 Файлы</button>
            <button data-panel="settings">⚙️ Настройки</button>
        </nav>
        <div class="hdr-sp"></div>
        <div class="hdr-u">
            <button id="btnOut">Выход</button>
        </div>
    </header>

    <div class="mn">
        <aside class="side" id="sidebar">
            <div class="side-hd">
                <h3>ФАЙЛЫ <span id="sideDir" style="font-weight:400;opacity:.5;text-transform:none;font-size:11px"></span></h3>
                <div class="side-acts">
                    <button id="bNewF" title="Новый файл">📄</button>
                    <button id="bNewD" title="Новая папка">📁</button>
                    <button id="bUpl" title="Загрузить">⬆️</button>
                    <button id="bRef" title="Обновить">🔄</button>
                </div>
            </div>
            <div class="side-tree" id="fileTree"></div>
        </aside>

        <div class="ct" id="ctArea">
            <div class="tabs" id="edTabs"></div>

            <div class="tb" id="toolbar" style="display:none">
                <div class="tb-g" id="modeGrp">
                    <button data-mode="source" class="on">Исходный код</button>
                    <button data-mode="visual">Визуальный</button>
                </div>
                <div class="tb-g" id="visTb" style="display:none">
                    <button data-cmd="bold" title="Жирный"><b>Ж</b></button>
                    <button data-cmd="italic" title="Курсив"><i>К</i></button>
                    <button data-cmd="underline" title="Подчёркнутый"><u>П</u></button>
                    <button data-cmd="strikeThrough" title="Зачёркнутый"><s>З</s></button>
                    <span style="width:1px;height:20px;background:var(--border-l);margin:0 4px"></span>
                    <select id="hdSel" title="Заголовок"><option value="">Заголовок</option><option value="H1">H1</option><option value="H2">H2</option><option value="H3">H3</option><option value="H4">H4</option><option value="P">Параграф</option></select>
                    <span style="width:1px;height:20px;background:var(--border-l);margin:0 4px"></span>
                    <button data-cmd="insertUnorderedList" title="Список">☰</button>
                    <button data-cmd="insertOrderedList" title="Нумерация">🔢</button>
                    <button data-cmd="justifyLeft" title="Левый край">⫷</button>
                    <button data-cmd="justifyCenter" title="Центр">≡</button>
                    <span style="width:1px;height:20px;background:var(--border-l);margin:0 4px"></span>
                    <button data-cmd="createLink" title="Ссылка">🔗</button>
                    <button data-cmd="insertImage" title="Изображение">🎴</button>
                    <button data-cmd="removeFormat" title="Сбросить">🚫</button>
                </div>
                <span class="tb-t" id="tbTitle"></span>
                <div class="tb-g">
                    <button id="bUndo" title="Отменить (Ctrl+Z)" style="display:none">↩</button>
                    <button id="bSave" title="Сохранить (Ctrl+S)">💾</button>
                </div>
            </div>

            <div style="flex:1;overflow:hidden;position:relative;min-height:0" id="edCont">
                <div class="welc on" id="welcScr">
                    <div class="ic">📝</div>
                    <h2>LandPage Edit</h2>
                    <p>Выберите файл в панели слева для редактирования</p>
                </div>

                <div class="sed" id="srcEd">
                    <div class="ln" id="lnNums"></div>
                    <div class="ew">
                        <pre class="eh" id="edHL"></pre>
                        <textarea class="eta" id="edTA" spellcheck="false" autocomplete="off" autocorrect="off" autocapitalize="off"></textarea>
                    </div>
                </div>
                
                <!-- Extedit -->
                <div id="visCtxBar" style="display:none;position:fixed;z-index:500;background:var(--surface);border:1px solid var(--border);border-radius:var(--r);box-shadow:var(--shl);padding:6px 10px;display:none;align-items:center;gap:6px;font-size:12px;max-width:420px;flex-wrap:wrap;">
                    <span id="visCtxLink" style="display:none;align-items:center;gap:4px;width:100%">
                        <span style="color:var(--text-l)">🔗</span>
                        <input id="visCtxHref" type="text" placeholder="https://..." style="flex:1;padding:3px 6px;border:1px solid var(--border);border-radius:var(--r);font-size:12px;min-width:120px">
                        <button class="btn btn-sm btn-p" id="visCtxHrefOk" title="Применить">✓</button>
                        <button class="btn btn-sm btn-g" id="visCtxHrefOpen" title="Открыть">↗</button>
                        <button class="btn btn-sm btn-d" id="visCtxHrefDel" title="Удалить ссылку">✕</button>
                    </span>
                    <span id="visCtxImg" style="display:none;align-items:center;gap:4px;width:100%">
                        <span style="color:var(--text-l)">🎴</span>
                        <input id="visCtxSrc" type="text" placeholder="src..." style="flex:1;padding:3px 6px;border:1px solid var(--border);border-radius:var(--r);font-size:12px;min-width:100px">
                        <input id="visCtxAlt" type="text" placeholder="alt..." style="width:80px;padding:3px 6px;border:1px solid var(--border);border-radius:var(--r);font-size:12px">
                        <button class="btn btn-sm btn-p" id="visCtxImgOk" title="Применить">✓</button>
                        <button class="btn btn-sm btn-d" id="visCtxImgDel" title="Удалить картинку">✕</button>
                    </span>
                </div>
                <!-- Extedit -->
                
                <div class="ved" id="visEd">
                    <div class="ved-c" id="visEdC" contenteditable="true"></div>
                </div>

                <div class="imgp" id="imgPrv">
                    <div class="img-tb" id="imgTb">
                        <div class="img-tb-g">
                            <button id="imgCrop" title="Обрезка">✂️ Обрезка</button>
                            <button id="imgResize" title="Размер">📐 Размер</button>
                        </div>
                        <div class="img-tb-g">
                            <button id="imgRotL" title="Повернуть влево 90°">↺ 90°</button>
                            <button id="imgRotR" title="Повернуть вправо 90°">↻ 90°</button>
                            <button id="imgRot180" title="Повернуть на 180°">↔ 180°</button>
                        </div>
                        <div class="img-tb-g">
                            <button id="imgFlipH" title="Отразить горизонтально">↔ Гор.</button>
                            <button id="imgFlipV" title="Отразить вертикально">↕ Верт.</button>
                        </div>
                        <div class="img-tb-g">
                            <button id="imgReset" title="Сбросить изменения">↩ Сброс</button>
                            <button id="imgSave" title="Сохранить" class="img-tb-save">💾 Сохранить</button>
                        </div>
                        <span class="img-tb-info" id="imgInfo"></span>
                    </div>
                    <div class="img-ed" id="imgEd">
                        <canvas id="imgCvs"></canvas>
                        <div class="crop-ov" id="cropOv" style="display:none"></div>
                        <div class="crop-sel" id="cropSel"></div>
                    </div>
                    <div class="img-crop-bar" id="cropBar" style="display:none">
                        <span>Выделите область обрезки мышью</span>
                        <button id="cropApply" class="btn btn-p btn-sm">Применить</button>
                        <button id="cropCancel" class="btn btn-g btn-sm">Отмена</button>
                    </div>
                </div>

                <div class="setp" id="setPanel">
                    <h2>⚙️ Настройки</h2>
                    <div class="set-s">
                        <h3>Редактор</h3>
                        <div class="set-r"><label>Тема редактора</label><select id="sTheme"><option value="dark">Тёмная</option><option value="light">Светлая</option></select></div>
                        <div class="set-r"><label>Размер шрифта</label><input type="number" id="sFS" min="10" max="24" value="13"></div>
                        <div class="set-r"><label>Режим по умолчанию</label><select id="sMode"><option value="source">Исходный код</option><option value="visual">Визуальный</option></select></div>
                        <div class="set-r"><label>Автосохранение (сек, 0 — выкл)</label><input type="number" id="sAS" min="0" max="300" value="0"></div>
                    </div>
                    <div class="set-s">
                        <h3>Файловая система</h3>
                        <div class="set-r"><label>Показывать скрытые файлы</label><input type="checkbox" id="sHide"></div>
                        <div class="set-r" style="flex-direction:column;align-items:flex-start;gap:6px">
                            <label>Разрешённые расширения (через запятую)</label>
                            <textarea id="sExt" rows="2" style="width:100%"></textarea>
                        </div>
                    </div>
                    <div class="set-s">
                        <h3>Безопасность</h3>
                        <div class="set-r" style="flex-direction:column;align-items:flex-start;gap:6px">
                            <label>Сменить пароль</label>
                            <input type="password" id="sCurP" placeholder="Текущий пароль" style="width:100%">
                            <input type="password" id="sNewP" placeholder="Новый пароль (мин. 6 символов)" style="width:100%">
                        </div>
                    </div>
                    <div style="display:flex;gap:8px;margin-top:8px">
                        <button class="btn btn-p" id="bSaveSet">Сохранить настройки</button>
                        <button class="btn btn-g" id="bChP">Сменить пароль</button>
                    </div>
                </div>
            </div>

            <div class="sb" id="sbar">
                <span id="stPath">—</span>
                <span id="stMod" class="mod" style="display:none">●</span>
                <div class="sr">
                    <span id="stSize">—</span>
                    <span id="stLn">—</span>
                    <span id="stExt">—</span>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Modals -->
<div class="mo" id="moConfirm">
    <div class="md"><div class="md-h"><h3 id="cfTitle">Подтверждение</h3><button class="cl" data-close="moConfirm">✕</button></div>
    <div class="md-b"><p id="cfMsg"></p></div>
    <div class="md-f"><button class="btn btn-g" data-close="moConfirm">Отмена</button><button class="btn btn-d" id="cfOk">Подтвердить</button></div></div>
</div>

<div class="mo" id="moCreate">
    <div class="md"><div class="md-h"><h3 id="crTitle">Создать</h3><button class="cl" data-close="moCreate">✕</button></div>
    <div class="md-b"><div class="fg"><label>Имя</label><input type="text" id="crName" placeholder="например: page.html"></div></div>
    <div class="md-f"><button class="btn btn-g" data-close="moCreate">Отмена</button><button class="btn btn-p" id="crOk">Создать</button></div></div>
</div>

<div class="mo" id="moRename">
    <div class="md"><div class="md-h"><h3>Переименовать</h3><button class="cl" data-close="moRename">✕</button></div>
    <div class="md-b"><div class="fg"><label>Новое имя</label><input type="text" id="rnName"></div></div>
    <div class="md-f"><button class="btn btn-g" data-close="moRename">Отмена</button><button class="btn btn-p" id="rnOk">Переименовать</button></div></div>
</div>

<div class="mo" id="moUpload">
    <div class="md"><div class="md-h"><h3>Загрузить файлы</h3><button class="cl" data-close="moUpload">✕</button></div>
    <div class="md-b">
        <div class="dz" id="dropZ"><div class="ic">📂</div><p>Перетащите файлы или нажмите для выбора</p><input type="file" id="fInput" multiple style="display:none"></div>
        <div id="upList" style="margin-top:12px;font-size:13px"></div>
    </div>
    <div class="md-f"><button class="btn btn-g" data-close="moUpload">Отмена</button><button class="btn btn-p" id="upOk">Загрузить</button></div></div>
</div>

<div class="mo" id="moInfo">
    <div class="md"><div class="md-h"><h3>Свойства</h3><button class="cl" data-close="moInfo">✕</button></div>
    <div class="md-b" id="infoC"></div></div>
</div>

<div class="mo" id="moResize">
    <div class="md"><div class="md-h"><h3>Изменить размер</h3><button class="cl" data-close="moResize">✕</button></div>
    <div class="md-b">
        <div style="display:flex;gap:12px;align-items:center">
            <div class="fg" style="flex:1;margin:0"><label>Ширина (px)</label><input type="number" id="rsW" min="1" max="10000"></div>
            <span style="margin-top:20px;font-size:18px;color:var(--text-m)" id="rsLock" title="Сохранять пропорции">🔒</span>
            <div class="fg" style="flex:1;margin:0"><label>Высота (px)</label><input type="number" id="rsH" min="1" max="10000"></div>
        </div>
        <div style="margin-top:8px;font-size:12px;color:var(--text-l)" id="rsCurSize"></div>
    </div>
    <div class="md-f"><button class="btn btn-g" data-close="moResize">Отмена</button><button class="btn btn-p" id="rsOk">Применить</button></div></div>
</div>

<!-- Context menu -->
<div class="cm" id="ctxMenu">
    <div class="cm-i" data-action="open">📂 Открыть</div>
    <div class="cm-i" data-action="opentab">🌐 Открыть в новой вкладке</div>
    <div class="cm-i" data-action="copylink">🔗 Копировать ссылку</div>
    <div class="cm-s"></div>
    <div class="cm-i" data-action="rename">✏️ Переименовать</div>
    <div class="cm-i" data-action="info">ℹ️ Свойства</div>
    <div class="cm-s"></div>
    <div class="cm-i dg" data-action="delete">🗑 Удалить</div>
</div>

<div class="nots" id="nots"></div>

<script>
(function() {
'use strict';
const SELF = <?= json_encode(basename($_SERVER['PHP_SELF'])) ?>;
const S = {
    csrf: null,
    curFile: null,
    curDir: '',
    edMode: 'source',
    tabs: [],
    contents: {},
    originals: {},
    dirty: {},
    settings: {},
    autoTimer: null,
    _hlTimer: null,
};

// ==================== API ====================
const API = {
    async call(action, data = {}) {
        const fd = new FormData();
        fd.append('action', action);
        fd.append('csrf_token', S.csrf || '');
        for (const [k, v] of Object.entries(data)) {
            if (v !== undefined && v !== null) fd.append(k, typeof v === 'object' ? JSON.stringify(v) : v);
        }
        try {
            const r = await fetch(SELF, { method: 'POST', body: fd });
            const j = await r.json();
            if (!j.success) throw new Error(j.error || 'Ошибка запроса');
            return j;
        } catch (e) {
            if (e.message && !e.message.includes('JSON')) UI.notify(e.message, 'er');
            else UI.notify('Ошибка соединения', 'er');
            throw e;
        }
    },
    async login(u, p) {
        const fd = new FormData();
        fd.append('action', 'login');
        fd.append('username', u);
        fd.append('password', p);
        const r = await fetch(SELF, { method: 'POST', body: fd });
        return r.json();
    },
    async checkAuth() {
        const r = await fetch(SELF + '?action=check_auth');
        return r.json();
    }
};

// ==================== UI ====================
const UI = {
    $(s) { return document.querySelector(s); },
    $$(s) { return document.querySelectorAll(s); },
    notify(msg, type = '') {
        const c = this.$('#nots');
        const el = document.createElement('div');
        el.className = 'not ' + type;
        el.textContent = msg;
        c.appendChild(el);
        setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 300); }, 3500);
    },
    showMo(id) { this.$(`#${id}`).classList.add('on'); },
    hideMo(id) { this.$(`#${id}`).classList.remove('on'); },
    confirm(title, msg) {
        return new Promise(res => {
            this.$('#cfTitle').textContent = title;
            this.$('#cfMsg').textContent = msg;
            this.showMo('moConfirm');
            const btn = this.$('#cfOk');
            const h = () => { btn.removeEventListener('click', h); this.hideMo('moConfirm'); res(true); };
            btn.addEventListener('click', h);
        });
    },
    hideCtx() { this.$('#ctxMenu').classList.remove('on'); },
    esc(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }
};

// ==================== AUTH ====================
const Auth = {
    async init() {
        try {
            const d = await API.checkAuth();
            if (d.logged_in) { S.csrf = d.csrf_token; this.showApp(); }
            else this.showLogin();
        } catch { this.showLogin(); }
    },
    showLogin() { UI.$('#authScreen').style.display = 'flex'; UI.$('#app').classList.remove('on'); UI.$('#loginUser').focus(); },
    showApp() { UI.$('#authScreen').style.display = 'none'; UI.$('#app').classList.add('on'); Settings.load(); },
    async doLogin(u, p) {
        try {
            const d = await API.login(u, p);
            if (!d.success) throw new Error(d.error);
            S.csrf = d.csrf_token;
            this.showApp();
            UI.notify('Добро пожаловать!', 'ok');
            Tree.refresh();
        } catch (e) {
            const el = UI.$('#loginErr');
            el.textContent = e.message; el.style.display = 'block';
        }
    },
    async doLogout() {
        try { await API.call('logout'); } catch {}
        S.csrf = null; S.curFile = null; S.tabs = []; S.contents = {}; S.originals = {}; S.dirty = {};
        UI.$('#app').classList.remove('on');
        this.showLogin();
    }
};

// ==================== FILE TREE ====================
const Tree = {
    async load(dir = '', depth = 0) {
    try {
        const d = await API.call('list', { path: dir });
        this.render(d.items, dir, depth);
    } catch {}
    },
    render(items, dir, depth = 0) {
    const tree = UI.$('#fileTree');
    if (!dir) {
        tree.innerHTML = '';
        if (!items.length) { tree.innerHTML = '<div class="empty-d">Пустая директория</div>'; return; }
        const root = document.createElement('div');
        items.forEach(i => root.appendChild(this.mkItem(i, 0)));
        tree.appendChild(root);
    } else {
        const parent = tree.querySelector(`[data-path="${CSS.escape(dir)}"]`);
        if (!parent) return;
        let ch = parent.nextElementSibling;
        if (!ch || !ch.classList.contains('tfc')) {
            ch = document.createElement('div');
            ch.className = 'tfc';
            parent.after(ch);
        }
        ch.innerHTML = '';
        if (!items.length) ch.innerHTML = '<div class="empty-d" style="padding-left:' + (depth * 7 + 7) + 'px">Пусто</div>';
        else items.forEach(i => ch.appendChild(this.mkItem(i, depth)));
        ch.classList.add('open');
    }
    },
    mkItem(item, depth = 0) {
    const el = document.createElement('div');
    el.className = 'ti';
    el.dataset.path = item.path;
    el.dataset.isDir = item.is_dir ? '1' : '0';
    el.dataset.depth = depth;
    const indent = depth * 7;
    el.innerHTML = `<span class="ic-indent" style="width:${indent}px;flex-shrink:0"></span><span class="ic">${this.icon(item)}</span><span class="nm">${UI.esc(item.name)}</span>`;
    el.addEventListener('click', e => {
        e.stopPropagation();
        if (item.is_dir) {
            S.curDir = item.path;
            this.toggle(item.path, el, depth);
        } else {
            S.curDir = item.path.split('/').slice(0, -1).join('/');
            Ed.open(item.path);
        }
    });
    el.addEventListener('contextmenu', e => { e.preventDefault(); e.stopPropagation(); this.ctx(e, item); });
    return el;
    },
    async toggle(path, el, depth = 0) {
    const open = el.classList.toggle('on');
    if (open) {
        await this.load(path, depth + 1);
        const ic = el.querySelector('.ic');
        if (ic) ic.textContent = '📂';
        const sd = document.getElementById('sideDir');
        if (sd) sd.textContent = S.curDir ? ('/ ' + S.curDir) : '';
    } else {
        const ch = el.nextElementSibling;
        if (ch && ch.classList.contains('tfc')) ch.classList.remove('open');
        const ic = el.querySelector('.ic');
        if (ic) ic.textContent = '📁';
    }
    },
    ctx(e, item) {
        const m = UI.$('#ctxMenu');
        const sd = document.getElementById('sideDir');
        if (sd) sd.textContent = S.curDir ? ('/ ' + S.curDir) : '';
        let x = e.clientX, y = e.clientY;
        m.style.left = '-9999px'; m.style.top = '-9999px';
        m.classList.add('on');
        const mw = m.offsetWidth, mh = m.offsetHeight;
        if (x + mw > window.innerWidth) x = window.innerWidth - mw - 8;
        if (y + mh > window.innerHeight) y = window.innerHeight - mh - 8;
        m.style.left = x + 'px'; m.style.top = y + 'px';
        m._item = item;
        S.curDir = item.is_dir ? item.path : (item.path.split('/').slice(0, -1).join('/'));
        const oi = m.querySelector('[data-action="open"]');
        if (oi) oi.style.display = item.is_dir ? 'none' : '';
        const ot = m.querySelector('[data-action="opentab"]');
        if (ot) ot.style.display = item.is_dir ? 'none' : '';
        const cl = m.querySelector('[data-action="copylink"]');
        if (cl) cl.style.display = item.is_dir ? 'none' : '';
        UI.$$('.ti').forEach(el => el.classList.remove('on'));
        const ti = UI.$(`.ti[data-path="${CSS.escape(item.path)}"]`);
        if (ti) ti.classList.add('on');
    },
    icon(item) {
        if (item.is_dir) return '📁';
        const m = { html:'📑',htm:'📑',css:'🔵',js:'🟡',php:'🟣',json:'📋',xml:'📋',md:'📝',txt:'📄',svg:'🎴',jpg:'🎴',jpeg:'🎴',png:'🎴',gif:'🎴',webp:'🎴',ico:'🎴',pdf:'📕',zip:'📦' };
        return m[item.ext] || '📄';
    },
    refresh() { UI.$('#fileTree').innerHTML = ''; this.load(''); }
};

// ==================== EDITOR ====================
// Image editor module
const ImgEdit = {
    cvs: null, ctx: null, img: null,
    path: '', origSrc: '', origW: 0, origH: 0,
    dirty: false, cropMode: false,
    cropRect: null, cropStart: null,
    scaleRatio: 1, lockAspect: true,

    init() {
        this.cvs = document.getElementById('imgCvs');
        this.ctx = this.cvs.getContext('2d');
        this.bindToolbar();
        this.bindCrop();
        this.bindResizeModal();
    },

    bindToolbar() {
        document.getElementById('imgCrop').onclick = () => this.startCrop();
        document.getElementById('imgResize').onclick = () => this.openResize();
        document.getElementById('imgRotL').onclick = () => this.rotate(-90);
        document.getElementById('imgRotR').onclick = () => this.rotate(90);
        document.getElementById('imgRot180').onclick = () => this.rotate(180);
        document.getElementById('imgFlipH').onclick = () => this.flip('h');
        document.getElementById('imgFlipV').onclick = () => this.flip('v');
        document.getElementById('imgReset').onclick = () => this.reset();
        document.getElementById('imgSave').onclick = () => this.save();
    },

    bindCrop() {
        const ov = document.getElementById('cropOv');
        const sel = document.getElementById('cropSel');
        let dragging = false;

        ov.onmousedown = e => {
            if (!this.cropMode) return;
            dragging = true;
            const r = ov.getBoundingClientRect();
            this.cropStart = { x: e.clientX - r.left, y: e.clientY - r.top };
            this.cropRect = { x: this.cropStart.x, y: this.cropStart.y, w: 0, h: 0 };
            sel.className = 'crop-sel vis';
            sel.style.left = this.cropStart.x + 'px';
            sel.style.top = this.cropStart.y + 'px';
            sel.style.width = '0px';
            sel.style.height = '0px';
            e.preventDefault();
        };

        const onMove = e => {
            if (!dragging) return;
            const r = ov.getBoundingClientRect();
            const cx = Math.min(Math.max(e.clientX - r.left, 0), r.width);
            const cy = Math.min(Math.max(e.clientY - r.top, 0), r.height);
            const x = Math.min(this.cropStart.x, cx);
            const y = Math.min(this.cropStart.y, cy);
            const w = Math.abs(cx - this.cropStart.x);
            const h = Math.abs(cy - this.cropStart.y);
            this.cropRect = { x, y, w, h };
            sel.style.left = x + 'px';
            sel.style.top = y + 'px';
            sel.style.width = w + 'px';
            sel.style.height = h + 'px';
        };

        const onUp = () => { dragging = false; };

        document.addEventListener('mousemove', onMove);
        document.addEventListener('mouseup', onUp);

        document.getElementById('cropApply').onclick = () => this.applyCrop();
        document.getElementById('cropCancel').onclick = () => this.cancelCrop();
    },

    bindResizeModal() {
        const wI = document.getElementById('rsW');
        const hI = document.getElementById('rsH');
        const lock = document.getElementById('rsLock');
        const ok = document.getElementById('rsOk');

        lock.onclick = () => {
            this.lockAspect = !this.lockAspect;
            lock.textContent = this.lockAspect ? '🔒' : '🔓';
        };

        wI.oninput = () => {
            if (!this.lockAspect || !this.origW) return;
            hI.value = Math.round(wI.value * this.origH / this.origW);
        };
        hI.oninput = () => {
            if (!this.lockAspect || !this.origH) return;
            wI.value = Math.round(hI.value * this.origW / this.origH);
        };

        ok.onclick = () => {
            const w = parseInt(wI.value), h = parseInt(hI.value);
            if (w > 0 && h > 0) this.applyResize(w, h);
            UI.hideMo('moResize');
        };
    },

    open(path) {
        this.path = path;
        this.dirty = false;
        this.cancelCrop();
        const i = new Image();
        i.onload = () => {
            this.img = i;
            this.origSrc = i.src;
            this.origW = i.naturalWidth;
            this.origH = i.naturalHeight;
            this.drawToCanvas(i);
            this.updateInfo();
            UI.$('#imgPrv').classList.add('on');
        };
        i.onerror = () => {
            UI.notify('Не удалось загрузить изображение', 'er');
        };
        i.src = '?action=get_image&path=' + encodeURIComponent(path);
    },

    drawToCanvas(img) {
        const ed = document.getElementById('imgEd');
        const maxW = ed.clientWidth - 20;
        const maxH = ed.clientHeight - 20;
        let w = img.naturalWidth || img.width;
        let h = img.naturalHeight || img.height;
        this.scaleRatio = 1;
        if (w > maxW || h > maxH) {
            const s = Math.min(maxW / w, maxH / h);
            this.scaleRatio = s;
        }
        this.cvs.width = w;
        this.cvs.height = h;
        this.ctx.drawImage(img, 0, 0, w, h);
    },

    updateInfo() {
        const w = this.cvs.width, h = this.cvs.height;
        const sz = this.origW + '×' + this.origH;
        const cur = w + '×' + h;
        const txt = (sz === cur) ? sz : sz + ' → ' + cur;
        document.getElementById('imgInfo').textContent = txt + (this.dirty ? ' •' : '');
    },

    startCrop() {
        if (this.cropMode) { this.cancelCrop(); return; }
        this.cropMode = true;
        document.getElementById('cropOv').style.display = 'block';
        document.getElementById('cropBar').style.display = 'flex';
        document.getElementById('imgCrop').classList.add('on');
    },

    cancelCrop() {
        this.cropMode = false;
        this.cropRect = null;
        document.getElementById('cropOv').style.display = 'none';
        document.getElementById('cropBar').style.display = 'none';
        document.getElementById('cropSel').className = 'crop-sel';
        document.getElementById('imgCrop').classList.remove('on');
    },
    
    applyCrop() {
    if (!this.cropRect || this.cropRect.w < 5 || this.cropRect.h < 5) {
        UI.notify('Выделите область для обрезки', 'wr');
        return;
    }
    const r = this.cropRect;

    const cvsRect = this.cvs.getBoundingClientRect();
    const edRect  = document.getElementById('imgEd').getBoundingClientRect();

    const offX = cvsRect.left - edRect.left;
    const offY = cvsRect.top  - edRect.top;

    let cx = r.x - offX;
    let cy = r.y - offY;
    let cw = r.w;
    let ch = r.h;

    const dispW = cvsRect.width;
    const dispH = cvsRect.height;

    const rx2 = Math.min(cx + cw, dispW);
    const ry2 = Math.min(cy + ch, dispH);
    cx = Math.max(0, cx);
    cy = Math.max(0, cy);
    cw = rx2 - cx;
    ch = ry2 - cy;

    if (cw < 5 || ch < 5) {
        UI.notify('Выделите область для обрезки', 'wr');
        return;
    }

    const scaleX = this.cvs.width  / dispW;
    const scaleY = this.cvs.height / dispH;

    let sx = Math.round(cx * scaleX);
    let sy = Math.round(cy * scaleY);
    let sw = Math.round(cw * scaleX);
    let sh = Math.round(ch * scaleY);

    sx = Math.max(0, sx);
    sy = Math.max(0, sy);
    sw = Math.min(sw, this.cvs.width  - sx);
    sh = Math.min(sh, this.cvs.height - sy);

    if (sw < 1 || sh < 1) {
        UI.notify('Выделите область для обрезки', 'wr');
        return;
    }

    const tmp = document.createElement('canvas');
    tmp.width = sw; tmp.height = sh;
    tmp.getContext('2d').drawImage(this.cvs, sx, sy, sw, sh, 0, 0, sw, sh);
    this.cvs.width  = sw;
    this.cvs.height = sh;
    this.ctx.drawImage(tmp, 0, 0);
    this.cancelCrop();
    this.dirty = true;
    this.updateInfo();
    },

    openResize() {
        document.getElementById('rsW').value = this.cvs.width;
        document.getElementById('rsH').value = this.cvs.height;
        document.getElementById('rsCurSize').textContent = 'Текущий: ' + this.cvs.width + ' × ' + this.cvs.height;
        this.origW = this.cvs.width;
        this.origH = this.cvs.height;
        UI.showMo('moResize');
    },

    applyResize(w, h) {
        const tmp = document.createElement('canvas');
        tmp.width = w; tmp.height = h;
        tmp.getContext('2d').drawImage(this.cvs, 0, 0, this.cvs.width, this.cvs.height, 0, 0, w, h);
        this.cvs.width = w; this.cvs.height = h;
        this.ctx.drawImage(tmp, 0, 0);
        this.dirty = true;
        this.updateInfo();
    },

    rotate(deg) {
        this.cancelCrop();
        const cw = this.cvs.width, ch = this.cvs.height;
        const tmp = document.createElement('canvas');
        const tc = tmp.getContext('2d');
        if (deg === 90 || deg === -90) {
            tmp.width = ch; tmp.height = cw;
        } else {
            tmp.width = cw; tmp.height = ch;
        }
        tc.save();
        tc.translate(tmp.width / 2, tmp.height / 2);
        tc.rotate(deg * Math.PI / 180);
        tc.drawImage(this.cvs, -cw / 2, -ch / 2);
        tc.restore();
        this.cvs.width = tmp.width; this.cvs.height = tmp.height;
        this.ctx.drawImage(tmp, 0, 0);
        this.dirty = true;
        this.updateInfo();
    },

    flip(dir) {
        this.cancelCrop();
        const w = this.cvs.width, h = this.cvs.height;
        const tmp = document.createElement('canvas');
        tmp.width = w; tmp.height = h;
        const tc = tmp.getContext('2d');
        tc.save();
        if (dir === 'h') { tc.translate(w, 0); tc.scale(-1, 1); }
        else { tc.translate(0, h); tc.scale(1, -1); }
        tc.drawImage(this.cvs, 0, 0);
        tc.restore();
        this.ctx.clearRect(0, 0, w, h);
        this.ctx.drawImage(tmp, 0, 0);
        this.dirty = true;
        this.updateInfo();
    },

    reset() {
        if (!this.origSrc) return;
        this.cancelCrop();
        const i = new Image();
        i.onload = () => {
            this.img = i;
            this.drawToCanvas(i);
            this.dirty = false;
            this.updateInfo();
        };
        i.src = this.origSrc;
    },

    async save() {
        if (!this.dirty) { UI.notify('Нет изменений', 'wr'); return; }
        const ext = this.path.split('.').pop().toLowerCase();
        const mimeMap = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp' };
        const mime = mimeMap[ext] || 'image/png';
        const q = (ext === 'jpg' || ext === 'jpeg' || ext === 'webp') ? 0.92 : undefined;
        const data = this.cvs.toDataURL(mime, q);
        try {
            const r = await API.call('save_image', { path: this.path, data: data });
            this.dirty = false;
            this.updateInfo();
            UI.notify('Изображение сохранено', 'ok');
            if (r.format_changed && r.new_path) {
                Ed.close(this.path);
                Ed.open(r.new_path);
            } else {
                Tree.refresh();
            }
        } catch (e) {}
    }
};

const Ed = {
    async open(path) {
        if (S.tabs.includes(path)) { this.switchTab(path); return; }
        const ext = path.split('.').pop().toLowerCase();
        const isImg = ['jpg','jpeg','png','gif','svg','webp','ico','bmp'].includes(ext);
        if (isImg) {
            S.contents[path] = '';
            S.originals[path] = '';
            S.dirty[path] = false;
            S.tabs.push(path);
            this.addTab(path);
            this.switchTab(path);
            return;
        }
        try {
            const d = await API.call('read', { path });
            S.contents[path] = d.content;
            S.originals[path] = d.content;
            S.dirty[path] = false;
            S.tabs.push(path);
            this.addTab(path);
            this.switchTab(path);
        } catch {}
    },
    addTab(path) {
        const name = path.split('/').pop();
        const t = document.createElement('div');
        t.className = 'tab'; t.dataset.path = path;
        t.innerHTML = `<span>${UI.esc(name)}</span><span class="tx">✕</span>`;
        t.addEventListener('click', e => { e.target.classList.contains('tx') ? this.close(path) : this.switchTab(path); });
        UI.$('#edTabs').appendChild(t);
    },
    switchTab(path) {
        S.curFile = path;
        UI.$$('.tab').forEach(t => t.classList.toggle('on', t.dataset.path === path));
        const content = S.contents[path] || '';
        const ext = path.split('.').pop().toLowerCase();
        const isHTML = ['html','htm'].includes(ext);
        const isImg = ['jpg','jpeg','png','gif','svg','webp','ico','bmp'].includes(ext);

        // Скрыть всё
        UI.$('#welcScr').classList.remove('on');
        UI.$('#srcEd').classList.remove('on');
        UI.$('#visEd').classList.remove('on');
        UI.$('#visTb').style.display = 'none';
        UI.$('#imgPrv').classList.remove('on');
        UI.$('#setPanel').classList.remove('on');
        UI.$('#modeGrp').style.display = 'none';
        UI.$('#toolbar').style.display = 'flex';

        if (isImg) {
            this.showImg(path);
        } else if (isHTML) {
            UI.$('#modeGrp').style.display = 'flex';
            const mode = S.settings.default_editor_mode || 'source';
            this.setMode(mode, content, ext);
        } else {
            this.setMode('source', content, ext);
        }
        this.markDirty();
        UI.$('#stPath').textContent = path;
        UI.$('#stExt').textContent = ext.toUpperCase();
    },
    setMode(mode, content, ext) {
        S.edMode = mode;
        content = content !== undefined ? content : (S.contents[S.curFile] || '');
        ext = ext || (S.curFile ? S.curFile.split('.').pop().toLowerCase() : 'txt');
        const isHTML = ['html','htm'].includes(ext);

        UI.$$('#modeGrp button').forEach(b => b.classList.toggle('on', b.dataset.mode === mode));
        UI.$('#visTb').style.display = (mode === 'visual' && isHTML) ? 'flex' : 'none';

        if (mode === 'visual' && isHTML) this.showVis(content);
        else this.showSrc(content, ext);
        const ub = UI.$('#bUndo');
        if (ub) ub.style.display = (mode === 'source' || mode === 'visual') ? '' : 'none';
    },
    showSrc(content, ext) {
        UI.$('#srcEd').classList.add('on');
        UI.$('#visEd').classList.remove('on');
        const ta = UI.$('#edTA');
        ta.value = content;
        this.hl(content, ext);
        this.lnNums(content);
    },
    showVis(content) {
        UI.$('#srcEd').classList.remove('on');
        UI.$('#visEd').classList.add('on');
        let body = content;
        const m = content.match(/<body[^>]*>([\s\S]*)<\/body>/i);
        if (m) body = m[1];
        const vc = UI.$('#visEdC');
        vc.innerHTML = body;
    },
    showImg(path) {
        UI.$('#srcEd').classList.remove('on');
        UI.$('#visEd').classList.remove('on');
        UI.$('#visTb').style.display = 'none';
        UI.$('#modeGrp').style.display = 'none';
        ImgEdit.open(path);
    },
    getContent() {
        if (S.edMode === 'visual') {
            let html = UI.$('#visEdC').innerHTML;
            const orig = S.originals[S.curFile] || '';
            if (orig.match(/<html/i)) {
                const hm = orig.match(/<head[^>]*>[\s\S]*<\/head>/i);
                const head = hm ? hm[0] : '<head><meta charset="UTF-8"></head>';
                const ba = orig.match(/<body([^>]*)>/i);
                const attrs = ba ? ba[1] : '';
                html = `<!DOCTYPE html>\n<html>\n${head}\n<body${attrs}>\n${html}\n</body>\n</html>`;
            }
            return html;
        }
        return UI.$('#edTA').value;
    },
    async save() {
        if (!S.curFile) return;
        const ext = S.curFile.split('.').pop().toLowerCase();
        const isImg = ['jpg','jpeg','png','gif','svg','webp','ico','bmp'].includes(ext);
        if (isImg) { await ImgEdit.save(); return; }
        const c = this.getContent();
        try {
            const d = await API.call('save', { path: S.curFile, content: c });
            S.contents[S.curFile] = c;
            S.originals[S.curFile] = c;
            S.dirty[S.curFile] = false;
            this.markDirty();
            UI.$('#stSize').textContent = d.size_formatted || '';
            UI.notify('Файл сохранён', 'ok');
        } catch {}
    },
    undo() {
    if (S.edMode === 'source') {
        // Для textarea — нативный undo через execCommand
        UI.$('#edTA').focus();
        document.execCommand('undo');
    } else if (S.edMode === 'visual') {
        // Для contenteditable — нативный undo
        UI.$('#visEdC').focus();
        document.execCommand('undo');
    }
    },
    close(path) {
        const idx = S.tabs.indexOf(path);
        if (idx === -1) return;
        S.tabs.splice(idx, 1);
        delete S.contents[path]; delete S.originals[path]; delete S.dirty[path];
        const tab = UI.$(`.tab[data-path="${CSS.escape(path)}"]`);
        if (tab) tab.remove();
        if (S.curFile === path) {
            if (S.tabs.length) this.switchTab(S.tabs[Math.min(idx, S.tabs.length - 1)]);
            else {
                S.curFile = null;
                UI.$('#welcScr').classList.add('on');
                UI.$('#srcEd').classList.remove('on');
                UI.$('#visEd').classList.remove('on');
                UI.$('#imgPrv').classList.remove('on');
                ImgEdit.cancelCrop();
                UI.$('#toolbar').style.display = 'none';
                UI.$('#stPath').textContent = '—'; UI.$('#stSize').textContent = '—'; UI.$('#stLn').textContent = '—'; UI.$('#stExt').textContent = '—';
            }
        }
    },
    markDirty() {
        const ind = UI.$('#stMod');
        ind.style.display = (S.curFile && S.dirty[S.curFile]) ? 'inline' : 'none';
        if (S.curFile) {
            const tab = UI.$(`.tab[data-path="${CSS.escape(S.curFile)}"]`);
            if (tab) {
                const name = S.curFile.split('/').pop();
                tab.querySelector('span:first-child').textContent = S.dirty[S.curFile] ? '● ' + name : name;
            }
        }
    },

    // ---- Syntax Highlighting ----
    hl(code, ext) {
        UI.$('#edHL').innerHTML = this.doHL(code, ext) + '\n';
    },
    doHL(code, ext) {
        code = this.esc(code);
        switch (ext) {
            case 'html': case 'htm': return this.hlHTML(code);
            case 'css': return this.hlCSS(code);
            case 'js': return this.hlJS(code);
            case 'php': return this.hlPHP(code);
            case 'json': return this.hlJSON(code);
            case 'xml': return this.hlXML(code);
            case 'md': return this.hlMD(code);
            default: return code;
        }
    },
    esc(s) { return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); },
    tok(code, pats) {
        const tks = []; let r = code; let idx = 0;
        for (const {re, cls} of pats) {
            r = r.replace(re, m => {
                const ph = `\x01_${idx}_\x02`;
                tks.push({ ph, h: `<span class="hl-${cls}">${m}</span>` });
                idx++; return ph;
            });
        }
        for (let i = tks.length - 1; i >= 0; i--) r = r.replace(tks[i].ph, tks[i].h);
        return r.replace(/\x01_\d+_\x02/g, '');
    },
    hlHTML(c) { return this.tok(c, [
        {re:/&lt;!--[\s\S]*?--&gt;/g, cls:'comment'},
        {re:/(&lt;\/?)([\w-]+)/g, cls:'tag'},
        {re:/\b([\w-]+)(=)/g, cls:'attr'},
        {re:/&quot;[^&]*?&quot;/g, cls:'string'},
    ]); },
    hlCSS(c) { return this.tok(c, [
        {re:/\/\*[\s\S]*?\*\//g, cls:'comment'},
        {re:/([.#][\w-]+|\w+(?=\s*\{))/g, cls:'tag'},
        {re:/([\w-]+)(\s*:)/g, cls:'attr'},
        {re:/#[0-9a-fA-F]{3,8}\b/g, cls:'number'},
        {re:/\b\d+(\.\d+)?(px|em|rem|%|vh|vw|s|ms|deg)?\b/g, cls:'number'},
    ]); },
    hlJS(c) { return this.tok(c, [
        {re:/\/\/.*/g, cls:'comment'},
        {re:/\/\*[\s\S]*?\*\//g, cls:'comment'},
        {re:/(&#39;|&quot;|`)(?:[^\\]|\\.)*?\1/g, cls:'string'},
        {re:/\b(const|let|var|function|return|if|else|for|while|do|switch|case|break|continue|new|this|class|extends|import|export|from|default|try|catch|finally|throw|typeof|instanceof|in|of|async|await|yield|null|undefined|true|false)\b/g, cls:'keyword'},
        {re:/\b\d+(\.\d+)?\b/g, cls:'number'},
    ]); },
    hlPHP(c) { return this.tok(c, [
        {re:/\/\/.*/g, cls:'comment'},
        {re:/\/\*[\s\S]*?\*\//g, cls:'comment'},
        {re:/#.*/g, cls:'comment'},
        {re:/(&#39;|&quot;)(?:[^\\]|\\.)*?\1/g, cls:'string'},
        {re:/\$\w+/g, cls:'variable'},
        {re:/\b(function|return|if|else|elseif|for|foreach|while|do|switch|case|break|continue|new|class|extends|implements|public|private|protected|static|abstract|interface|namespace|use|require|include|echo|print|try|catch|finally|throw|null|true|false|array)\b/g, cls:'keyword'},
        {re:/\b\d+(\.\d+)?\b/g, cls:'number'},
    ]); },
    hlJSON(c) { return this.tok(c, [
        {re:/&quot;[^&]*?&quot;\s*(?=:)/g, cls:'attr'},
        {re:/&quot;[^&]*?&quot;/g, cls:'string'},
        {re:/\b(true|false|null)\b/g, cls:'keyword'},
        {re:/\b-?\d+(\.\d+)?([eE][+-]?\d+)?\b/g, cls:'number'},
    ]); },
    hlXML(c) { return this.tok(c, [
        {re:/&lt;!--[\s\S]*?--&gt;/g, cls:'comment'},
        {re:/(&lt;\/?)([\w:-]+)/g, cls:'tag'},
        {re:/\b([\w:-]+)(=)/g, cls:'attr'},
        {re:/&quot;[^&]*?&quot;/g, cls:'string'},
    ]); },
    hlMD(c) { return this.tok(c, [
        {re:/^#{1,6}\s.+$/gm, cls:'keyword'},
        {re:/\*\*[^*]+\*\*/g, cls:'keyword'},
        {re:/\*[^*]+\*/g, cls:'string'},
        {re:/`[^`]+`/g, cls:'string'},
        {re:/\[([^\]]+)\]\([^)]+\)/g, cls:'function'},
    ]); },

    // ---- Line Numbers ----
    lnNums(code) {
        const n = (code || '').split('\n').length;
        const a = []; for (let i = 1; i <= n; i++) a.push(i);
        UI.$('#lnNums').innerHTML = a.join('<br>');
    },

    // ---- Source Input ----
    onSrcInput() {
        const ta = UI.$('#edTA');
        const c = ta.value;
        const ext = S.curFile ? S.curFile.split('.').pop().toLowerCase() : 'txt';
        this.lnNums(c);
        S.contents[S.curFile] = c;
        S.dirty[S.curFile] = (S.originals[S.curFile] !== undefined && c !== S.originals[S.curFile]);
        this.markDirty();
        clearTimeout(S._hlTimer);
        S._hlTimer = setTimeout(() => this.hl(c, ext), c.length > 10000 ? 150 : 30);
    }
};

// ==================== SETTINGS ====================
const Settings = {
    async load() {
        try {
            const d = await API.call('get_settings');
            S.settings = d.settings || {};
            this.apply();
        } catch {}
    },
    apply() {
        const s = S.settings;
        UI.$('#sTheme').value = s.editor_theme || 'dark';
        UI.$('#sFS').value = s.editor_font_size || 13;
        UI.$('#sMode').value = s.default_editor_mode || 'source';
        UI.$('#sAS').value = s.auto_save_interval || 0;
        UI.$('#sHide').checked = !!s.show_hidden_files;
        UI.$('#sExt').value = s.allowed_extensions || '';
        this.theme(s.editor_theme || 'dark');
        this.fontSize(s.editor_font_size || 13);
        this.autoSave(s.auto_save_interval || 0);
    },
    theme(t) {
        const root = document.documentElement.style;
        if (t === 'dark') {
            root.setProperty('--ed-bg', '#1e1e2e');
            root.setProperty('--ed-tx', '#cdd6f4');
            root.setProperty('--ed-gt', '#313244');
            root.setProperty('--ed-ln', '#45475a');
        } else {
            root.setProperty('--ed-bg', '#fafafa');
            root.setProperty('--ed-tx', '#333');
            root.setProperty('--ed-gt', '#eee');
            root.setProperty('--ed-ln', '#ccc');
        }
    },
    fontSize(sz) {
        const px = sz + 'px', lh = (sz * 1.6) + 'px';
        ['edTA', 'edHL', 'lnNums'].forEach(id => {
            const el = UI.$(`#${id}`);
            if (el) { el.style.fontSize = px; el.style.lineHeight = lh; }
        });
    },
    autoSave(sec) {
        if (S.autoTimer) clearInterval(S.autoTimer);
        if (sec > 0) S.autoTimer = setInterval(() => { if (S.curFile && S.dirty[S.curFile]) Ed.save(); }, sec * 1000);
    },
    async save() {
        const st = {
            editor_theme: UI.$('#sTheme').value,
            editor_font_size: parseInt(UI.$('#sFS').value) || 13,
            default_editor_mode: UI.$('#sMode').value,
            auto_save_interval: parseInt(UI.$('#sAS').value) || 0,
            show_hidden_files: UI.$('#sHide').checked,
            allowed_extensions: UI.$('#sExt').value.trim(),
        };
        try {
            await API.call('save_settings', { settings: st });
            S.settings = st; this.apply();
            UI.notify('Настройки сохранены', 'ok');
        } catch {}
    },
    async changePass() {
        const cur = UI.$('#sCurP').value, nw = UI.$('#sNewP').value;
        if (!cur || !nw) { UI.notify('Заполните оба поля', 'wn'); return; }
        try {
            await API.call('change_password', { current_password: cur, new_password: nw });
            UI.$('#sCurP').value = ''; UI.$('#sNewP').value = '';
            UI.notify('Пароль изменён', 'ok');
        } catch {}
    }
};

// ==================== FILE OPS ====================
const FO = {
    _crtType: 'file',
    _rnPath: '',
    _upFiles: null,

    targetDir() {
    if (S.curDir) return S.curDir;
    if (S.curFile) { const p = S.curFile.split('/'); p.pop(); return p.join('/'); }
    return '';
    },
    async createFile() {
        const name = UI.$('#crName').value.trim();
        if (!name) { UI.notify('Введите имя', 'wn'); return; }
        const dir = this.targetDir();
        const path = dir ? dir + '/' + name : name;
        try { await API.call('create_file', { path }); UI.hideMo('moCreate'); Tree.refresh(); Ed.open(path); UI.notify('Файл создан ' + path, 'ok'); } catch {}
    },
    async createDir() {
        const name = UI.$('#crName').value.trim();
        if (!name) { UI.notify('Введите имя', 'wn'); return; }
        const dir = this.targetDir();
        const path = dir ? dir + '/' + name : name;
        try { await API.call('create_dir', { path }); UI.hideMo('moCreate'); Tree.refresh(); UI.notify('Папка создана ' + path, 'ok'); } catch {}
    },
    async del(path) {
        const name = path.split('/').pop();
        if (!(await UI.confirm('Удаление', `Удалить «${name}»? Это необратимо.`))) return;
        try {
            await API.call('delete', { path });
            if (S.tabs.includes(path)) Ed.close(path);
            Tree.refresh(); UI.notify('Удалено', 'ok');
        } catch {}
    },
    rename(path) {
        this._rnPath = path;
        UI.$('#rnName').value = path.split('/').pop();
        UI.showMo('moRename');
        UI.$('#rnName').focus();
        UI.$('#rnName').select();
    },
    async doRename() {
        const nn = UI.$('#rnName').value.trim();
        if (!nn) { UI.notify('Введите имя', 'wn'); return; }
        try {
            const d = await API.call('rename', { path: this._rnPath, new_name: nn });
            UI.hideMo('moRename');
            Tree.refresh();
            if (S.tabs.includes(this._rnPath)) {
                const idx = S.tabs.indexOf(this._rnPath);
                S.tabs[idx] = d.new_path;
                S.contents[d.new_path] = S.contents[this._rnPath];
                S.originals[d.new_path] = S.originals[this._rnPath];
                S.dirty[d.new_path] = S.dirty[this._rnPath];
                delete S.contents[this._rnPath]; delete S.originals[this._rnPath]; delete S.dirty[this._rnPath];
                if (S.curFile === this._rnPath) S.curFile = d.new_path;
                const tab = UI.$(`.tab[data-path="${CSS.escape(this._rnPath)}"]`);
                if (tab) { tab.dataset.path = d.new_path; tab.querySelector('span:first-child').textContent = nn; }
            }
            UI.notify('Переименовано', 'ok');
        } catch {}
    },
    async upload(files) {
        const dir = this.targetDir();
        const fd = new FormData();
        fd.append('action', 'upload'); fd.append('csrf_token', S.csrf || ''); fd.append('path', dir);
        for (const f of files) fd.append('files[]', f);
        try {
            const r = await fetch(SELF, { method: 'POST', body: fd });
            const j = await r.json();
            if (j.success) {
                UI.hideMo('moUpload'); Tree.refresh();
                const msg = [];
                if (j.uploaded?.length) msg.push('Загружено: ' + j.uploaded.join(', '));
                if (j.errors?.length) msg.push('Ошибки: ' + j.errors.join('; '));
                UI.notify(msg.join('. ') || 'Загрузка завершена', j.errors?.length ? 'wn' : 'ok');
            } else UI.notify(j.error || 'Ошибка загрузки', 'er');
        } catch { UI.notify('Ошибка загрузки', 'er'); }
    },
    async info(path) {
        try {
            const d = await API.call('info', { path });
            const i = d.info;
            let h = '<table style="width:100%;font-size:13px">';
            const row = (l, v) => `<tr><td style="padding:4px 8px;color:var(--text-l)">${l}</td><td style="padding:4px 8px">${v}</td></tr>`;
            h += row('Имя', UI.esc(i.name));
            h += row('Путь', UI.esc(i.path));
            h += row('Тип', i.is_dir ? 'Папка' : 'Файл');
            h += row('Размер', i.size_formatted);
            if (i.file_count !== undefined) h += row('Файлов', i.file_count);
            h += row('Изменён', i.modified);
            h += row('Создан', i.created);
            h += row('Права', i.permissions);
            h += '</table>';
            UI.$('#infoC').innerHTML = h;
            UI.showMo('moInfo');
        } catch {}
    }
};

// ==================== EVENTS ====================
function init() {
    ImgEdit.init();
    // Login
    UI.$('#loginForm').addEventListener('submit', e => { e.preventDefault(); Auth.doLogin(UI.$('#loginUser').value, UI.$('#loginPass').value); });
    UI.$('#btnOut').addEventListener('click', () => Auth.doLogout());

    // Sidebar
    UI.$('#togSide').addEventListener('click', () => UI.$('#sidebar').classList.toggle('hide'));
    UI.$('#bNewF').addEventListener('click', () => { FO._crtType = 'file'; UI.$('#crTitle').textContent = 'Новый файл'; UI.$('#crName').value = ''; UI.$('#crName').placeholder = 'например: page.html'; UI.showMo('moCreate'); UI.$('#crName').focus(); });
    UI.$('#bNewD').addEventListener('click', () => { FO._crtType = 'dir'; UI.$('#crTitle').textContent = 'Новая папка'; UI.$('#crName').value = ''; UI.$('#crName').placeholder = 'например: images'; UI.showMo('moCreate'); UI.$('#crName').focus(); });
    UI.$('#bUpl').addEventListener('click', () => { UI.$('#upList').innerHTML = ''; UI.$('#fInput').value = ''; UI.showMo('moUpload'); });
    UI.$('#bRef').addEventListener('click', () => {const sd = document.getElementById('sideDir'); sd.textContent = ''; S.curDir = ''; Tree.refresh();});
    UI.$('#crOk').addEventListener('click', () => FO._crtType === 'dir' ? FO.createDir() : FO.createFile());
    UI.$('#crName').addEventListener('keydown', e => { if (e.key === 'Enter') UI.$('#crOk').click(); });
    
    // Rename
    UI.$('#rnOk').addEventListener('click', () => FO.doRename());
    UI.$('#rnName').addEventListener('keydown', e => { if (e.key === 'Enter') UI.$('#rnOk').click(); });

    // Upload
    const dz = UI.$('#dropZ'), fi = UI.$('#fInput');
    dz.addEventListener('click', () => fi.click());
    dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('dov'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('dov'));
    dz.addEventListener('drop', e => { e.preventDefault(); dz.classList.remove('dov'); FO._upFiles = e.dataTransfer.files; updUpList(e.dataTransfer.files); });
    fi.addEventListener('change', () => { FO._upFiles = fi.files; updUpList(fi.files); });
    UI.$('#upOk').addEventListener('click', () => { FO._upFiles?.length ? FO.upload(FO._upFiles) : UI.notify('Выберите файлы', 'wn'); });

    function updUpList(files) {
        const l = UI.$('#upList'); l.innerHTML = '';
        for (const f of files) { const d = document.createElement('div'); d.textContent = `${f.name} (${(f.size/1024).toFixed(1)} КБ)`; l.appendChild(d); }
    }

    // Context menu
    document.addEventListener('click', () => UI.hideCtx());
    UI.$$('#ctxMenu .cm-i').forEach(it => {
        it.addEventListener('click', () => {
            const act = it.dataset.action, item = UI.$('#ctxMenu')._item;
            if (!item) return;
            UI.hideCtx();
            switch (act) {
                case 'open': Ed.open(item.path); break;
                case 'opentab':
                    const link = item.path.startsWith('/') ? item.path : '/' + item.path;
                    const openertext = location.href.replaceAll('?', '') + link;
                    window.open(openertext.replace('/' + SELF + '/', '/'), '_blank');
                    break;
                case 'copylink': {
                    const link = item.path.startsWith('/') ? item.path : '/' + item.path;
                    const copylink = location.href.replaceAll('?', '') + link;
                    navigator.clipboard.writeText(copylink.replace('/' + SELF, '')).then(() => {
                        UI.notify('Ссылка скопирована: ' + link, 'ok');
                    }).catch(() => {
                        // Fallback если clipboard API недоступен
                        prompt('Скопируйте ссылку:', copylink.replace('/' + SELF, ''));
                    });
                    break;
                }
                case 'rename': FO.rename(item.path); break;
                case 'delete': FO.del(item.path); break;
                case 'info': FO.info(item.path); break;
            }
        });
    });

    // Modal close
    UI.$$('[data-close]').forEach(b => b.addEventListener('click', () => UI.hideMo(b.dataset.close)));
    UI.$$('.mo').forEach(o => o.addEventListener('click', e => { if (e.target === o) o.classList.remove('on'); }));

    // Source editor
    const ta = UI.$('#edTA');
    ta.addEventListener('input', () => Ed.onSrcInput());
    ta.addEventListener('scroll', () => {
        const hlPre = UI.$('#edHL');
        hlPre.scrollTop = ta.scrollTop;
        hlPre.scrollLeft = ta.scrollLeft;
        UI.$('#lnNums').scrollTop = ta.scrollTop;
    });
    ta.addEventListener('keydown', e => {
        if (e.key === 'Tab') {
            e.preventDefault();
            const s = ta.selectionStart, end = ta.selectionEnd, v = ta.value;
            if (e.shiftKey) {
                const ls = v.lastIndexOf('\n', s - 1) + 1;
                if (v.substring(ls, ls + 4) === '    ') { ta.value = v.substring(0, ls) + v.substring(ls + 4); ta.selectionStart = ta.selectionEnd = s - 4; }
                else if (v[ls] === '\t') { ta.value = v.substring(0, ls) + v.substring(ls + 1); ta.selectionStart = ta.selectionEnd = s - 1; }
            } else {
                ta.value = v.substring(0, s) + '    ' + v.substring(end);
                ta.selectionStart = ta.selectionEnd = s + 4;
            }
            Ed.onSrcInput();
        }
    });

    // Mode switch
    UI.$$('#modeGrp button').forEach(b => {
        b.addEventListener('click', () => {
            const mode = b.dataset.mode;
            const ext = S.curFile ? S.curFile.split('.').pop().toLowerCase() : 'txt';
            if (S.edMode === 'visual' && mode === 'source') S.contents[S.curFile] = Ed.getContent();
            else if (S.edMode === 'source' && mode === 'visual') S.contents[S.curFile] = UI.$('#edTA').value;
            Ed.setMode(mode, S.contents[S.curFile], ext);
        });
    });

    // Visual toolbar
    UI.$$('#visTb button[data-cmd]').forEach(b => {
        b.addEventListener('click', () => {
            const cmd = b.dataset.cmd;
            if (cmd === 'createLink') { const u = prompt('URL ссылки:'); if (u) document.execCommand(cmd, false, u); }
            else if (cmd === 'insertImage') { const u = prompt('URL изображения:'); if (u) document.execCommand(cmd, false, u); }
            else document.execCommand(cmd, false, null);
        });
    });
    UI.$('#hdSel').addEventListener('change', e => { if (e.target.value) { document.execCommand('formatBlock', false, e.target.value); e.target.value = ''; } });
    UI.$('#visEdC').addEventListener('input', () => { if (S.curFile) { S.dirty[S.curFile] = true; Ed.markDirty(); } });
    
    //Extedit
    (function() {
        const bar   = document.getElementById('visCtxBar');
        const vc    = document.getElementById('visEdC');
        let activeEl = null;
    
        function hideBar() {
            bar.style.display = 'none';
            if (activeEl) {
                activeEl.classList.remove('vis-sel-link', 'vis-sel-img');
                activeEl = null;
            }
        }
    
        function showBar(el, x, y) {
            if (activeEl && activeEl !== el) {
                activeEl.classList.remove('vis-sel-link', 'vis-sel-img');
            }
            activeEl = el;
            const isLink = el.tagName === 'A';
            const isImg  = el.tagName === 'IMG';
    
            document.getElementById('visCtxLink').style.display = isLink ? 'flex' : 'none';
            document.getElementById('visCtxImg').style.display  = isImg  ? 'flex' : 'none';
    
            if (isLink) {
                document.getElementById('visCtxHref').value = el.getAttribute('href') || '';
                el.classList.add('vis-sel-link');
            }
            if (isImg) {
                document.getElementById('visCtxSrc').value = el.getAttribute('src') || '';
                document.getElementById('visCtxAlt').value = el.getAttribute('alt') || '';
                el.classList.add('vis-sel-img');
            }
    
            bar.style.display = 'flex';
            
            const bw = 440, bh = 40;
            let lx = x, ly = y + 12;
            if (lx + bw > window.innerWidth)  lx = window.innerWidth  - bw - 8;
            if (ly + bh > window.innerHeight) ly = y - bh - 8;
            bar.style.left = lx + 'px';
            bar.style.top  = ly + 'px';
        }
    
        vc.addEventListener('click', function(e) {
            const target = e.target;
            const link = target.closest('a');
            const img  = target.tagName === 'IMG' ? target : null;
    
            if (link) { e.preventDefault(); showBar(link, e.clientX, e.clientY); return; }
            if (img)  { showBar(img, e.clientX, e.clientY); return; }
            hideBar();
        });
    
        document.addEventListener('click', function(e) {
            if (!vc.contains(e.target) && !bar.contains(e.target)) hideBar();
        }, true);
    
        document.addEventListener('keydown', e => { if (e.key === 'Escape') hideBar(); });
    
        document.getElementById('visCtxHrefOk').onclick = function() {
            if (!activeEl) return;
            const val = document.getElementById('visCtxHref').value.trim();
            if (val) activeEl.setAttribute('href', val);
            markVisualDirty();
            hideBar();
        };
        document.getElementById('visCtxHref').addEventListener('keydown', e => {
            if (e.key === 'Enter') document.getElementById('visCtxHrefOk').click();
        });
        document.getElementById('visCtxHrefOpen').onclick = function() {
            const href = document.getElementById('visCtxHref').value.trim();
            if (href) window.open(href, '_blank');
        };
        document.getElementById('visCtxHrefDel').onclick = function() {
            if (!activeEl) return;
            const parent = activeEl.parentNode;
            while (activeEl.firstChild) parent.insertBefore(activeEl.firstChild, activeEl);
            parent.removeChild(activeEl);
            markVisualDirty();
            hideBar();
        };
    
        document.getElementById('visCtxImgOk').onclick = function() {
            if (!activeEl) return;
            const src = document.getElementById('visCtxSrc').value.trim();
            const alt = document.getElementById('visCtxAlt').value;
            if (src) activeEl.setAttribute('src', src);
            activeEl.setAttribute('alt', alt);
            markVisualDirty();
            hideBar();
        };
        document.getElementById('visCtxSrc').addEventListener('keydown', e => {
            if (e.key === 'Enter') document.getElementById('visCtxImgOk').click();
        });
        document.getElementById('visCtxImgDel').onclick = function() {
            if (!activeEl) return;
            activeEl.parentNode.removeChild(activeEl);
            markVisualDirty();
            hideBar();
        };
    
        function markVisualDirty() {
            if (S.curFile) { S.dirty[S.curFile] = true; Ed.markDirty(); }
        }
    })();
    //Extedit end
    
    // Save
    UI.$('#bSave').addEventListener('click', () => Ed.save());
    UI.$('#bUndo').addEventListener('click', () => Ed.undo());

    // Keyboard shortcuts
    document.addEventListener('keydown', e => {
        if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); Ed.save(); }
        if (e.key === 'Escape') { UI.hideCtx(); UI.$$('.mo.on').forEach(m => m.classList.remove('on')); UI.$('#setPanel').classList.remove('on'); }
    });

    // Header nav
    UI.$$('.hdr-nav button').forEach(b => {
        b.addEventListener('click', () => {
            UI.$$('.hdr-nav button').forEach(x => x.classList.remove('on'));
            b.classList.add('on');
            UI.$('#setPanel').classList.toggle('on', b.dataset.panel === 'settings');
        });
    });

    // Settings
    UI.$('#bSaveSet').addEventListener('click', () => Settings.save());
    UI.$('#bChP').addEventListener('click', () => Settings.changePass());

    // Cursor position in statusbar
    ta.addEventListener('click', updCur);
    ta.addEventListener('keyup', updCur);
    function updCur() {
        const v = ta.value, p = ta.selectionStart;
        const ls = v.substring(0, p).split('\n');
        UI.$('#stLn').textContent = `Стр ${ls.length}, Стб ${ls[ls.length-1].length+1}`;
    }
}

document.addEventListener('DOMContentLoaded', init);
})();
</script>
</body>
</html>
