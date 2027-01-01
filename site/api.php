<?php
/* Scan to Print: website side. Written for PHP 5.3 and newer.
   Errors are sent as {"err": "..."} with status 200, because this hosting drops replies with an error status. */
error_reporting(0);
require dirname(__FILE__) . '/config.php';
define('MAX_SCAN', 3221225472); // 3 GB per scan
$IN = $_POST + $_GET;

function out($x) { header('Content-Type: application/json'); header('Cache-Control: no-store'); echo json_encode($x); exit; }
function bad($m, $extra = array()) { out(array('err' => $m) + $extra); }
function arg($k, $d = '') { global $IN; return isset($IN[$k]) && is_string($IN[$k]) ? $IN[$k] : $d; }
function same($a, $b) { $a = (string)$a; $b = (string)$b; if (strlen($a) !== strlen($b)) return false; $r = 0; for ($i = 0; $i < strlen($a); $i++) $r |= ord($a[$i]) ^ ord($b[$i]); return $r === 0; }
function rnd($n) {
  if (function_exists('random_bytes')) return bin2hex(random_bytes($n));
  $ok = false; $b = openssl_random_pseudo_bytes($n, $ok);
  if (!$b || !$ok) bad('This server cannot make secure random numbers.');
  return bin2hex($b);
}
function getf($p) { $h = @fopen($p, 'rb'); if (!$h) return false; $s = stream_get_contents($h); fclose($h); return $s; }
function putf($p, $s) {
  $t = $p . '.tmp'; $h = @fopen($t, 'wb'); if (!$h) return false;
  $ok = fwrite($h, $s) === strlen($s); fclose($h);
  return $ok && @rename($t, $p);
}
// Each data file starts with a PHP exit line, so opening it in a browser shows nothing
function jread($p) { $s = getf($p); return $s === false ? null : json_decode(substr($s, strpos($s, "\n") + 1), true); }
function jwrite($p, $x) { if (!putf($p, "<?php exit; ?>\n" . json_encode($x))) bad('The website could not save. Check free space and folder permissions in your hosting panel.'); }
function lock() { global $DATA, $LOCK; if ($LOCK) return; $LOCK = @fopen($DATA . '/lock', 'c'); if (!$LOCK || !flock($LOCK, LOCK_EX)) bad('The website is busy. Try again.'); }
function rmdirs($d) { if (!is_dir($d)) return; foreach (scandir($d) as $f) if ($f !== '.' && $f !== '..') { $p = "$d/$f"; if (is_dir($p)) rmdirs($p); else @unlink($p); } @rmdir($d); }

if (!is_dir($DATA)) {
  if (!@mkdir($DATA, 0755)) bad('The website cannot create its storage folder. Check folder permissions in your hosting panel.');
  putf($DATA . '/.htaccess', "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
  putf($DATA . '/index.html', '');
}
$SET = jread($DATA . '/settings.php');

/* ---------- signing in ---------- */
function cookie($set, $days) {
  $exp = time() + $days * 86400;
  $v = $days > 0 ? $exp . '.' . hash_hmac('sha256', $exp . $set['hash'], $set['secret']) : '';
  header('Set-Cookie: scan=' . $v . '; Path=/; Max-Age=' . max(0, $days * 86400) . '; HttpOnly; Secure; SameSite=Strict');
}
function signed_in($set) {
  if (!$set || empty($_COOKIE['scan'])) return false;
  $p = explode('.', $_COOKIE['scan']);
  return count($p) === 2 && ctype_digit($p[0]) && $p[0] > time() && same(hash_hmac('sha256', $p[0] . $set['hash'], $set['secret']), $p[1]);
}
function too_many() { // 8 wrong tries per address, 60 in total, every 15 minutes
  global $DATA; lock();
  $ip = md5($_SERVER['REMOTE_ADDR']); $keep = array(); $mine = 0;
  foreach ((array)jread($DATA . '/fails.php') as $f) if ($f[0] > time() - 900) { $keep[] = $f; if ($f[1] === $ip) $mine++; }
  if ($mine >= 8 || count($keep) >= 60) bad('Too many wrong tries. Wait 15 minutes and try again.');
  return array($keep, $ip);
}
function failed($t) { global $DATA; $t[0][] = array(time(), $t[1]); jwrite($DATA . '/fails.php', $t[0]); }

/* ---------- scans ---------- */
function sdir($id) { global $DATA; if (!preg_match('/^[0-9a-f]{12}$/D', $id) || !is_file("$DATA/$id/scan.php")) bad('That scan no longer exists.', array('gone' => 1)); return "$DATA/$id"; }
function fname($n) { if (!preg_match('/^[a-z0-9-]{1,40}\.(jpg|jpeg|png|heic|heif|mov|mp4|m4v)$/D', $n)) bad('Only photos and videos can be scanned.'); return $n; }
function infiles($d) { $r = array(); foreach (scandir("$d/in") as $f) if (preg_match('/\.(jpg|jpeg|png|heic|heif|mov|mp4|m4v)$/D', $f)) $r[] = array('name' => $f, 'size' => filesize("$d/in/$f")); return $r; }
function view($d) { $s = jread("$d/scan.php"); $s['files'] = count(infiles($d)) + $s['taken']; unset($s['taken']); return $s; }
function patch($d, $x) { $s = jread("$d/scan.php"); foreach ($x as $k => $v) $s[$k] = $v; jwrite("$d/scan.php", $s); return $s; }

// One piece of a file. A repeated piece simply overwrites itself, so dropped connections can carry on.
function piece($target, $limit) {
  $off = arg('off'); if (!ctype_digit($off)) bad('Bad upload.');
  $f = isset($_FILES['f']) ? $_FILES['f'] : null;
  if (!$f || $f['error'] !== UPLOAD_ERR_OK) bad('The website refused the upload (code ' . ($f ? $f['error'] : 'none') . ', limit ' . ini_get('upload_max_filesize') . ').');
  $part = $target . '.part'; clearstatcache();
  $have = is_file($part) ? filesize($part) : 0;
  if ($off > $have) bad('Upload out of step.', array('have' => $have));
  if ($off + $f['size'] > $limit) bad('That is more than this site can hold for one scan.');
  $s = getf($f['tmp_name']); $h = @fopen($part, 'c'); if (!$h || $s === false) bad('The website could not save the upload.');
  ftruncate($h, (int)$off); fseek($h, (int)$off); $ok = fwrite($h, $s) === strlen($s); fclose($h);
  if (!$ok) bad('The website is out of space.');
  if (arg('last') === '1' && !@rename($part, $target)) bad('The website could not save the upload.');
  out(array('ok' => 1));
}
function send($p, $type) {
  if (!is_file($p)) bad('That file is not ready.');
  set_time_limit(0); while (ob_get_level()) ob_end_clean();
  header('Content-Type: ' . $type); header('Content-Length: ' . filesize($p)); header('Cache-Control: private, no-cache'); header('X-Content-Type-Options: nosniff');
  $h = fopen($p, 'rb'); while (!feof($h)) { echo fread($h, 262144); flush(); } fclose($h); exit;
}

$a = arg('a');

/* ---------- the Lenovo ---------- */
if (strpos($a, 'w_') === 0) {
  $k = isset($_SERVER['HTTP_X_WORKER_KEY']) ? $_SERVER['HTTP_X_WORKER_KEY'] : '';
  if (strlen($WORKER_KEY) < 32 || !same($WORKER_KEY, $k)) bad('Wrong key.', array('key' => 1));
  if ($a !== 'w_file' && $a !== 'w_hello') putf($DATA . '/seen.php', "<?php exit; ?>\n" . time());
  if ($a === 'w_hello') out(array('ok' => 1));
  if ($a === 'w_poll') {
    lock(); $best = null;
    foreach (glob($DATA . '/*/scan.php') as $p) {
      $s = jread($p); $d = dirname($p);
      if ($s['state'] === 'working' && arg('fresh') === '1') $s = patch($d, array('state' => 'queued'));
      if ($s['state'] === 'queued' && (!$best || $s['at'] < $best['at'])) $best = $s;
    }
    $job = null;
    if ($best) {
      $d = sdir($best['id']);
      patch($d, array('state' => 'working', 'message' => 'Sending photos to your computer', 'percent' => 1));
      $job = array('id' => $best['id'], 'files' => infiles($d));
    }
    out(array('job' => $job, 'deleted' => (array)jread($DATA . '/deleted.php')));
  }
  $d = sdir(arg('id'));
  if ($a === 'w_file') send("$d/in/" . fname(arg('name')), 'application/octet-stream');
  if ($a === 'w_got') { // safely on the Lenovo, so the website copy can go
    lock(); $n = 0;
    foreach (explode(',', arg('names')) as $f) if ($f !== '' && is_file("$d/in/" . fname($f))) { @unlink("$d/in/$f"); $n++; }
    $s = jread("$d/scan.php"); patch($d, array('taken' => $s['taken'] + $n)); out(array('ok' => 1));
  }
  if ($a === 'w_status') {
    lock(); $st = arg('state') === 'failed' ? 'failed' : 'working';
    patch($d, array('state' => $st, 'message' => substr(preg_replace('/[^\x20-\x7e]/', '', arg('message')), 0, 300), 'percent' => (int)arg('percent'))); out(array('ok' => 1));
  }
  $names = array('preview' => 'preview.stl', 'model' => 'model.stl');
  if ($a === 'w_piece' && isset($names[arg('what')])) piece("$d/new-" . $names[arg('what')], 209715200);
  if ($a === 'w_done') {
    lock(); $r = json_decode(arg('result'), true);
    if (!is_array($r) || !is_file("$d/new-preview.stl") || !is_file("$d/new-model.stl")) bad('The model did not arrive complete.');
    rename("$d/new-preview.stl", "$d/preview.stl"); rename("$d/new-model.stl", "$d/model.stl");
    patch($d, array('state' => 'done', 'message' => 'Ready', 'percent' => 100, 'result' => $r, 'built' => time())); out(array('ok' => 1));
  }
  bad('Unknown request.');
}

/* ---------- the phone ---------- */
$in = signed_in($SET);
if ($a === 'me') out(array('setup' => !$SET, 'in' => $in));
if ($a === 'file') { // the only thing read by plain link
  if (!$in) bad('Sign in first.', array('login' => 1));
  send(sdir(arg('id')) . (arg('what') === 'model' ? '/model.stl' : '/preview.stl'), 'application/octet-stream');
}
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || empty($_SERVER['HTTP_X_SCAN'])) bad('Unknown request.');
if ($a === 'setup') {
  $t = too_many();
  if (jread($DATA . '/settings.php')) bad('A password is already set.');
  if (!same($SETUP_CODE, strtolower(trim(arg('code'))))) { failed($t); bad('That setup code is not right.'); }
  $pw = arg('password'); if (strlen($pw) < 8 || strlen($pw) > 72) bad('Use 8 to 72 characters.');
  $salt = substr(rnd(16), 0, 22);
  $h = crypt($pw, '$2y$10$' . $salt); if (strlen($h) !== 60) $h = crypt($pw, '$2a$10$' . $salt);
  if (strlen($h) !== 60) bad('This server cannot store passwords safely. Choose a newer PHP version in the hosting panel.');
  $SET = array('hash' => $h, 'secret' => rnd(32)); jwrite($DATA . '/settings.php', $SET);
  cookie($SET, 90); out(array('ok' => 1));
}
if ($a === 'login') {
  $t = too_many();
  if (!$SET || !same($SET['hash'], crypt(arg('password'), $SET['hash']))) { failed($t); bad('That password is not right.'); }
  cookie($SET, 90); out(array('ok' => 1));
}
if (!$in) bad('Sign in first.', array('login' => 1));
if ($a === 'logout') { cookie($SET, 0); out(array('ok' => 1)); }
if ($a === 'list') {
  $l = array(); foreach (glob($DATA . '/*/scan.php') as $p) $l[] = view(dirname($p));
  usort($l, 'newest'); $seen = (int)jread($DATA . '/seen.php');
  out(array('scans' => $l, 'online' => $seen > time() - 120, 'seen' => $seen));
}
function newest($x, $y) { return $y['created'] - $x['created']; }
if ($a === 'new') {
  $id = rnd(6); $name = trim(preg_replace('/[\x00-\x1f]/', '', arg('name')));
  if ($name === '' || strlen($name) > 160 || !preg_match('//u', $name)) $name = 'Scan';
  if (!@mkdir("$DATA/$id") || !@mkdir("$DATA/$id/in")) bad('The website could not save. Check free space in your hosting panel.');
  jwrite("$DATA/$id/scan.php", array('id' => $id, 'name' => $name, 'created' => time(), 'state' => 'new', 'message' => '', 'percent' => 0, 'at' => 0, 'taken' => 0, 'size' => null, 'result' => null));
  out(view("$DATA/$id"));
}
$d = sdir(arg('id'));
if ($a === 'get') { $s = view($d); $s['online'] = (int)jread($DATA . '/seen.php') > time() - 120; out($s); }
if ($a === 'piece') {
  $s = jread("$d/scan.php"); if ($s['state'] === 'queued' || $s['state'] === 'working') bad('This scan is already being built.');
  $sum = 0; foreach (infiles($d) as $f) $sum += $f['size'];
  piece("$d/in/" . fname(arg('name')), MAX_SCAN - $sum);
}
if ($a === 'build') {
  lock(); $s = view($d);
  if (!$s['files']) bad('Add photos or a video first.');
  if ($s['state'] !== 'queued' && $s['state'] !== 'working') patch($d, array('state' => 'queued', 'message' => 'Waiting for your computer', 'percent' => 0, 'at' => time()));
  out(view($d));
}
if ($a === 'size') {
  $m = arg('measure'); $mm = (float)arg('mm');
  if (!in_array($m, array('height', 'width', 'longest'), true) || !($mm > 0 && $mm <= 10000)) bad('Enter a size between 0 and 10,000 mm.');
  lock(); patch($d, array('size' => array('measure' => $m, 'mm' => $mm))); out(view($d));
}
if ($a === 'delete') {
  lock(); $x = (array)jread($DATA . '/deleted.php'); $x[] = arg('id'); jwrite($DATA . '/deleted.php', array_slice($x, -300));
  rmdirs($d); out(array('ok' => 1));
}
bad('Unknown request.');
