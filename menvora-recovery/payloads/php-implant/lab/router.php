<?php
// Router lab: upload.php dilayani, file gambar dieksekusi seperti AddHandler.
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/upload.php') {
    require __DIR__ . '/upload.php';
    return true;
}
$file = __DIR__ . $path;
if (preg_match('/\.(jpg|jpeg|png|gif)$/', $path) && file_exists($file)) {
    include $file;   // meniru .htaccess: AddHandler php .jpg
    return true;
}
if (file_exists($file) && is_file($file)) {
    return false;
}
http_response_code(404);
echo 'Not Found';
return true;
