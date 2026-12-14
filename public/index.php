<?php
declare(strict_types=1);

spl_autoload_register(function (string $class): void {
    $file = __DIR__ . '/../src/' . $class . '.php';
    if (is_file($file)) require $file;
});

const QUESTIONS_FILE = __DIR__ . '/../data/questions.json';

// ---------------------------------------------------------------- helpers

function respond(int $status, array $payload): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    exit;
}
function ok(array $data, int $status = 200): never { respond($status, ['success' => true, 'data' => $data]); }
function fail(int $status, string $code, string $message): never
{
    respond($status, ['success' => false, 'error' => ['code' => $code, 'message' => $message]]);
}

// ---------------------------------------------------------------- headers / CORS

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');
header('Access-Control-Allow-Origin: ' . (getenv('CRAAP_ALLOWED_ORIGIN') ?: '*'));
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method === 'OPTIONS') { http_response_code(204); exit; }

// ---------------------------------------------------------------- routing

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$base = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '')), '/');
if ($base !== '' && str_starts_with($path, $base)) $path = substr($path, strlen($base));
$path = '/' . trim(preg_replace('#^/index\.php#', '', $path), '/');

try {
    $questions = new QuestionRepository(QUESTIONS_FILE);

    // GET /
    if ($path === '/' && $method === 'GET') {
        ok([
            'name' => 'CRAAP Web Assistant API',
            'endpoints' => [
                'GET /questions[?dimension=authority]' => 'All CRAAP questions with answers and tips',
                'GET /questions/{id}'                  => 'One question (1-15)',
                'POST /check-url'                      => 'Technical audit: HTTPS, SSL/TLS, WHOIS, domain structure. Body: {"url": "..."}',
                'GET /health'                          => 'Health check',
            ],
        ]);
    }

    // GET /health
    if ($path === '/health' && $method === 'GET') {
        ok(['status' => 'ok', 'time' => gmdate('c')]);
    }

    // GET /questions
    if ($path === '/questions' && $method === 'GET') {
        $dim = isset($_GET['dimension']) ? strtolower((string) $_GET['dimension']) : null;
        if ($dim !== null && !$questions->hasDimension($dim)) {
            fail(422, 'invalid_dimension', 'Dimension harus salah satu dari: currency, relevance, authority, accuracy, purpose.');
        }
        $list = $questions->all($dim);
        ok([
            'meta'       => $questions->meta(),
            'dimensions' => $questions->dimensions(),
            'count'      => count($list),
            'questions'  => $list,
        ]);
    }

    // GET /questions/{id}
    if (preg_match('#^/questions/(\d+)$#', $path, $m) && $method === 'GET') {
        $q = $questions->find((int) $m[1]);
        $q ?? fail(404, 'question_not_found', 'Pertanyaan tidak ditemukan (id 1-15).');
        ok($q);
    }

    // POST /check-url
    if ($path === '/check-url') {
        if ($method !== 'POST') fail(405, 'method_not_allowed', 'Gunakan metode POST.');

        $body = file_get_contents('php://input', false, null, 0, 8192) ?: '';
        $input = json_decode($body, true);
        $url = is_array($input) ? ($input['url'] ?? null) : ($_POST['url'] ?? null);
        if (!is_string($url) || trim($url) === '') {
            fail(422, 'url_required', 'Field "url" wajib diisi.');
        }

        set_time_limit(45);
        // The submitted URL is used only for this request and is never logged or stored.
        // ok((new UrlInspector(new WhoisClient()))->inspect($url));
        ok((new UrlInspector(new RDAPClient()))->inspect($url));
    }

    fail(404, 'not_found', 'Endpoint tidak ditemukan.');

} catch (ApiException $e) {
    fail($e->status, $e->errorCode, $e->getMessage());
} catch (Throwable $e) {
    error_log('[CRAAP API] ' . get_class($e) . ': ' . $e->getMessage());
    fail(500, 'server_error', 'Terjadi kesalahan pada server.');
}
