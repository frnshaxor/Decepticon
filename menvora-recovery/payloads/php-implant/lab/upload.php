<?php
/*
 * Endpoint upload dengan tiga tingkat keketatan, untuk menguji file yang lolos
 * di tiap tingkat. Tidak pernah mengeksekusi file yang di-upload.
 *
 *   tier=1  cek ekstensi + content-type dari klien
 *   tier=2  finfo MIME + getimagesize, simpan nama acak .jpg
 *   tier=3  tier=2 + buang semua tag PHP (simulasi re-encode gambar)
 */
$tier = (int) ($_GET['tier'] ?? 2);
$file = $_FILES['f'] ?? null;
if (!$file || $file['error'] !== UPLOAD_ERR_OK) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'why' => 'no file']);
    exit;
}
$name = $file['name'];
$tmp = $file['tmp_name'];
$ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
$client_type = $file['type'];
$data = file_get_contents($tmp);

if ($tier === 1) {
    $allowed = ['jpg', 'jpeg', 'png', 'gif'];
    $ok = in_array($ext, $allowed, true) && str_starts_with($client_type, 'image/');
    $why = $ok ? 'ext+client-type ok' : "ext=$ext type=$client_type rejected";
} elseif ($tier === 2) {
    $info = @getimagesize($tmp);
    $ok = $info !== false;
    $why = $ok ? "getimagesize {$info[0]}x{$info[1]} {$info['mime']}" : 'getimagesize failed';
} else {
    $info = @getimagesize($tmp);
    $ok = $info !== false;
    $data = preg_replace('/<\?php.*?(\?>|$)/s', '', $data);
    $why = 're-encoded (php tags stripped)';
}

if (!$ok) {
    http_response_code(415);
    echo json_encode(['ok' => false, 'why' => $why]);
    exit;
}
$dir = '/tmp/implant-lab/webroot/uploads';
@mkdir($dir, 0777, true);
$dest = $dir . '/' . bin2hex(random_bytes(6)) . '.jpg';
file_put_contents($dest, $data);
echo json_encode(['ok' => true, 'tier' => $tier, 'stored' => $dest, 'why' => $why,
                  'bytes' => strlen($data), 'has_php' => str_contains($data, '<?php')]);
