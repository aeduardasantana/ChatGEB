<?php
/**
 * ChatGEB - API de autenticação por email (OTP).
 * PHP >= 8.1 com PDO SQLite. Dados em diretório privado FORA do document root.
 * Não acessa o laboratório Apps Script nem expõe mensagens de pacientes.
 * O remetente deve ser configurado em mail-config.php (não inclui senhas).
 */
declare(strict_types=1);
ini_set('display_errors', '0');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, max-age=0');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');
if (empty($_SERVER['HTTPS']) || $_SERVER['HTTPS'] === 'off') {
    // Quando a Locaweb termina TLS em um proxy de confiança, configure HTTPS no host.
    // Nunca permita tokens por conexões sem indicação HTTPS.
    if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') !== 'https') {
        http_response_code(403);
        echo json_encode(['ok' => false, 'error' => 'Acesso exige HTTPS.']);
        exit;
    }
}
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_secure', '1');
ini_set('session.gc_maxlifetime', '43200');
session_name('CHATGEB_AUTH');
session_set_cookie_params([
    'lifetime' => 0, 'path' => '/', 'secure' => true,
    'httponly' => true, 'samesite' => 'Lax'
]);
session_start();
function response(array $obj, int $status=200): never {
    http_response_code($status);
    echo json_encode($obj, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}
function fail(string $message, int $status=400): never {
    response(['ok'=>false, 'error'=>$message], $status);
}
function env_config(): array {
    $candidate = __DIR__ . '/mail-config.php';
    $cfg = is_file($candidate) ? require $candidate : [];
    return is_array($cfg) ? $cfg : [];
}
function sender(): string {
    $cfg = env_config();
    $address = trim((string)(getenv('CHATGEB_FROM_EMAIL') ?: ($cfg['from_email'] ?? '')));
    if (!filter_var($address, FILTER_VALIDATE_EMAIL) || preg_match('/[\r\n]/', $address)) return '';
    return $address;
}
function runtime_private_dir(): string {
    // Subdomínio Locaweb: /conta/public_html/chatgeb -> /conta/.chatgeb-private
    // Usa o MESMO banco de dados privado da instalação anterior.
    $parent = dirname(__DIR__, 2);
    $docRoot = realpath($_SERVER['DOCUMENT_ROOT'] ?? '') ?: '';
    $resolvedParent = realpath($parent) ?: '';
    if (!$resolvedParent || !$docRoot || $resolvedParent === $docRoot || str_starts_with($resolvedParent . '/', $docRoot . '/')) {
        throw new RuntimeException('Não foi possível assegurar o diretório privado da aplicação.');
    }
    $dir = $parent . '/.chatgeb-private';
    if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
        throw new RuntimeException('Diretório de dados não gravável.');
    }
    @chmod($dir, 0700);
    $actual = realpath($dir);
    if (!$actual || $actual === $docRoot || str_starts_with($actual . '/', $docRoot . '/')) {
        throw new RuntimeException('Dados não podem ser gravados dentro do diretório público.');
    }
    return $actual;
}
function secret(string $dir): string {
    $file = $dir . '/auth.key';
    if (!file_exists($file)) {
        $handle = @fopen($file, 'x');
        if (!$handle) throw new RuntimeException('Não foi possível criar o segredo da autenticação.');
        fwrite($handle, bin2hex(random_bytes(32)));
        fclose($handle);
        @chmod($file, 0600);
    }
    $value = trim((string)file_get_contents($file));
    if (!preg_match('/^[a-f0-9]{64}$/', $value)) throw new RuntimeException('Chave de autenticação inválida.');
    return $value;
}
function db(string $dir): PDO {
    if (!extension_loaded('pdo_sqlite')) throw new RuntimeException('Extensão PHP pdo_sqlite indisponível.');
    $path = $dir . '/chatgeb-auth.sqlite3';
    $pdo = new PDO('sqlite:' . $path, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_TIMEOUT => 5
    ]);
    $pdo->exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
    $pdo->exec('CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, verified_at INTEGER NOT NULL,
      full_name TEXT NOT NULL DEFAULT "", ddi TEXT NOT NULL DEFAULT "",
      ddd TEXT NOT NULL DEFAULT "", whatsapp_number TEXT NOT NULL DEFAULT "",
      whatsapp_e164 TEXT NOT NULL DEFAULT "", birth_date TEXT NOT NULL DEFAULT "",
      birthday_opt_in INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL
    )');
    $pdo->exec('CREATE TABLE IF NOT EXISTS challenges (
      id TEXT PRIMARY KEY, email TEXT NOT NULL, session_binding TEXT NOT NULL,
      code_hash TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT "pending"
    )');
    $pdo->exec('CREATE TABLE IF NOT EXISTS request_limits (
      id INTEGER PRIMARY KEY AUTOINCREMENT, email_key TEXT NOT NULL,
      ip_key TEXT NOT NULL, created_at INTEGER NOT NULL
    )');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_challenge_email ON challenges(email, created_at)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_limit_email ON request_limits(email_key, created_at)');
    $pdo->exec('CREATE INDEX IF NOT EXISTS idx_limit_ip ON request_limits(ip_key, created_at)');
    if (file_exists($path)) @chmod($path, 0600);
    return $pdo;
}
function normalize_email($input): string {
    $email = strtolower(trim((string)$input));
    if (strlen($email) > 254 || !filter_var($email, FILTER_VALIDATE_EMAIL)) fail('Informe um endereço de e-mail válido.');
    return $email;
}
function body(): array {
    if (($_SERVER['CONTENT_TYPE'] ?? '') !== 'application/json' &&
        !str_starts_with((string)($_SERVER['CONTENT_TYPE'] ?? ''), 'application/json;')) {
        fail('Tipo de requisição inválido.', 415);
    }
    if ((int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 8192) fail('Requisição muito grande.', 413);
    $raw = file_get_contents('php://input', false, null, 0, 8193);
    if (strlen((string)$raw) > 8192) fail('Requisição muito grande.', 413);
    $data = json_decode((string)$raw, true);
    if (!is_array($data)) fail('Formato de requisição inválido.');
    return $data;
}
function csrf_token(): string {
    if (!isset($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(24));
    return (string)$_SESSION['csrf'];
}
function check_csrf(array $data): void {
    $host = strtolower((string)($_SERVER['HTTP_HOST'] ?? ''));
    $origin = (string)($_SERVER['HTTP_ORIGIN'] ?? '');
    if ($origin !== '' && parse_url($origin, PHP_URL_HOST) !== explode(':', $host)[0]) {
        fail('Origem não autorizada.', 403);
    }
    $sent = (string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
    if ($sent === '' || !hash_equals(csrf_token(), $sent)) fail('Sessão inválida. Atualize a página.', 403);
}
function binding(string $key): string { return hash_hmac('sha256', session_id(), $key); }
function session_user(PDO $pdo): ?array {
    $id = (string)($_SESSION['user_id'] ?? '');
    if ($id === '' || (int)($_SESSION['auth_until'] ?? 0) < time()) {
        unset($_SESSION['user_id'], $_SESSION['auth_until']);
        return null;
    }
    $stmt = $pdo->prepare('SELECT email,full_name,ddi,ddd,whatsapp_number,whatsapp_e164,birth_date,birthday_opt_in FROM accounts WHERE id=?');
    $stmt->execute([$id]);
    $r = $stmt->fetch();
    if (!$r) { unset($_SESSION['user_id'],$_SESSION['auth_until']); return null; }
    return [
        'email'=>(string)$r['email'], 'fullName'=>(string)$r['full_name'],
        'ddi'=>(string)$r['ddi'], 'ddd'=>(string)$r['ddd'],
        'number'=>(string)$r['whatsapp_number'], 'whatsapp'=>(string)$r['whatsapp_e164'],
        'birthDate'=>(string)$r['birth_date'], 'birthdayOptIn'=>(bool)$r['birthday_opt_in'],
        'profileComplete'=>($r['full_name']!=='' && $r['whatsapp_e164']!=='' && $r['birth_date']!=='')
    ];
}
function send_otp(PDO $pdo, string $key, array $input): never {
    $from = sender();
    if ($from === '') fail('A autenticação ainda aguarda a configuração do remetente de e-mail.', 503);
    $email = normalize_email($input['email'] ?? '');
    $now = time();
    $emailKey=hash_hmac('sha256', $email, $key);
    $ipKey=hash_hmac('sha256', (string)($_SERVER['REMOTE_ADDR'] ?? ''), $key);
    $pdo->exec('BEGIN IMMEDIATE TRANSACTION');
    try {
        $pdo->prepare('DELETE FROM request_limits WHERE created_at < ?')->execute([$now - 86400]);
        $s = $pdo->prepare('SELECT count(*) FROM request_limits WHERE email_key=? AND created_at>?');
        $s->execute([$emailKey, $now-86400]);
        if ((int)$s->fetchColumn() >= 6) { $pdo->rollBack(); fail('Limite de solicitações atingido. Tente amanhã.', 429); }
        $s = $pdo->prepare('SELECT count(*) FROM request_limits WHERE ip_key=? AND created_at>?');
        $s->execute([$ipKey, $now-86400]);
        if ((int)$s->fetchColumn() >= 20) { $pdo->rollBack(); fail('Limite de solicitações atingido neste acesso.', 429); }
        $s = $pdo->prepare('SELECT MAX(created_at) FROM request_limits WHERE email_key=?');
        $s->execute([$emailKey]);
        if ($now-(int)$s->fetchColumn() < 90) { $pdo->rollBack(); fail('Aguarde 90 segundos para solicitar outro código.', 429); }
        $pdo->prepare('INSERT INTO request_limits(email_key,ip_key,created_at) VALUES(?,?,?)')->execute([$emailKey,$ipKey,$now]);
        $pdo->prepare('UPDATE challenges SET status="superseded" WHERE email=? AND status="active"')->execute([$email]);
        $id=bin2hex(random_bytes(16));
        $code=(string)random_int(100000, 999999);
        $hash=hash_hmac('sha256', $id . '|' . $code, $key);
        $s=$pdo->prepare('INSERT INTO challenges(id,email,session_binding,code_hash,created_at,expires_at,attempts,status) VALUES(?,?,?,?,?,?,0,"pending")');
        $s->execute([$id,$email,binding($key),$hash,$now,$now+600]);
        $pdo->commit();
    } catch(Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
    // O remetente deve ser um endereço real e validado do domínio para passar pelas restrições do host.
    $headers = [
        'From: ChatGEB <'.$from.'>', 'Reply-To: '.$from,
        'MIME-Version: 1.0', 'Content-Type: text/plain; charset=UTF-8',
        'X-Auto-Response-Suppress: All'
    ];
    $subject = 'Seu codigo de acesso ao ChatGEB';
    $text = 'Seu codigo de acesso ao ChatGEB: '.$code."\n\n".
            'Validade: 10 minutos. Nao compartilhe este codigo.' ."\n\n".
            'Se nao solicitou, ignore esta mensagem.';
    $sent = @mail($email, $subject, $text, implode("\r\n", $headers), '-f' . $from);
    $pdo->prepare('UPDATE challenges SET status=? WHERE id=?')->execute([$sent?'active':'failed',$id]);
    if (!$sent) fail('Não foi possível enviar o código. Verifique o remetente configurado na hospedagem.', 503);
    $_SESSION['challenge_id'] = $id;
    response(['ok'=>true,'message'=>'Se o endereço estiver apto a receber mensagens, o código será entregue.','expiresInSeconds'=>600]);
}
function verify_otp(PDO $pdo,string $key,array $input): never {
    $id=(string)($_SESSION['challenge_id'] ?? '');
    $code=trim((string)($input['code'] ?? ''));
    if ($id==='' || !preg_match('/^[0-9]{6}$/',$code)) fail('Código inválido. Solicite um novo.');
    $pdo->exec('BEGIN IMMEDIATE TRANSACTION');
    try {
        $s=$pdo->prepare('SELECT * FROM challenges WHERE id=?');
        $s->execute([$id]);
        $r=$s->fetch();
        if (!$r || $r['status']!=='active' || !hash_equals($r['session_binding'],binding($key))) {
            $pdo->rollBack(); fail('Código indisponível. Solicite um novo.', 400);
        }
        if ((int)$r['expires_at'] < time()) {
            $pdo->prepare('UPDATE challenges SET status="expired" WHERE id=?')->execute([$id]);
            $pdo->commit(); fail('Código expirado. Solicite um novo.', 400);
        }
        if ((int)$r['attempts'] >= 5) {
            $pdo->rollBack(); fail('Limite de tentativas atingido.', 429);
        }
        $correct=hash_equals($r['code_hash'],hash_hmac('sha256',$id.'|'.$code,$key));
        $pdo->prepare('UPDATE challenges SET attempts=attempts+1,status=? WHERE id=?')
            ->execute([$correct?'used':((int)$r['attempts']>=4?'locked':'active'),$id]);
        if (!$correct) {
            $pdo->commit(); fail('Código incorreto.', 400);
        }
        $email=(string)$r['email'];
        $s=$pdo->prepare('SELECT id FROM accounts WHERE email=?');
        $s->execute([$email]);
        $accountId=$s->fetchColumn();
        if (!$accountId) {
            $accountId=bin2hex(random_bytes(16));
            $pdo->prepare('INSERT INTO accounts(id,email,verified_at,updated_at) VALUES(?,?,?,?)')
                ->execute([$accountId,$email,time(),time()]);
        }
        $pdo->commit();
        session_regenerate_id(true);
        $_SESSION['user_id']=$accountId;
        $_SESSION['auth_until']=time()+43200;
        $_SESSION['csrf']=bin2hex(random_bytes(24));
        unset($_SESSION['challenge_id']);
        response(['ok'=>true,'csrf'=>csrf_token(),'account'=>session_user($pdo)]);
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) $pdo->rollBack();
        throw $e;
    }
}
function valid_birth(string $birth): bool {
    if (!preg_match('/^\d{4}-\d{2}-\d{2}$/',$birth))return false;
    $d=DateTimeImmutable::createFromFormat('!Y-m-d',$birth);
    return $d!==false && $d->format('Y-m-d')===$birth && $birth<=gmdate('Y-m-d') && substr($birth,0,4)>='1900';
}
function save_profile(PDO $pdo,array $input): never {
    if (!session_user($pdo)) fail('Entre novamente para atualizar seus dados.',401);
    $fullName=trim((string)($input['fullName']??''));
    $fullName=preg_replace('/\s+/u',' ',$fullName) ?: '';
    $ddi=preg_replace('/\D/','',(string)($input['ddi']??''));
    $ddd=preg_replace('/\D/','',(string)($input['ddd']??''));
    $number=preg_replace('/\D/','',(string)($input['number']??''));
    $birth=(string)($input['birthDate']??'');
    if(strlen($fullName)<3||strlen($fullName)>120||!str_contains($fullName,' ')||preg_match('/[<>\r\n]/',$fullName))fail('Informe o nome completo.');
    if(!preg_match('/^[1-9][0-9]{0,2}$/',$ddi)||!preg_match('/^[0-9]{1,4}$/',$ddd)||
       !preg_match('/^[0-9]{6,12}$/',$number)||strlen($ddi.$ddd.$number)>15)fail('Informe DDI, DDD e WhatsApp válidos.');
    if(!valid_birth($birth))fail('Data de nascimento inválida.');
    $e164='+'.$ddi.$ddd.$number;
    $pdo->prepare('UPDATE accounts SET full_name=?,ddi=?,ddd=?,whatsapp_number=?,whatsapp_e164=?,birth_date=?,birthday_opt_in=?,updated_at=? WHERE id=?')
        ->execute([$fullName,'+'.$ddi,$ddd,$number,$e164,empty($input['birthdayOptIn'])?0:1,time(),$_SESSION['user_id']]);
    response(['ok'=>true,'account'=>session_user($pdo)]);
}
try {
    $startupStage='sqlite_extension';
    if (!extension_loaded('pdo_sqlite')) fail('O servidor não possui o módulo SQLite necessário.',503);
    $startupStage='private_directory';
    $dir=runtime_private_dir();
    $startupStage='auth_key';
    $key=secret($dir);
    $startupStage='database';
    $pdo=db($dir);
    $startupStage='chat_setup';
    require_once __DIR__ . '/chat-functions.php';
    chat_setup($pdo);
    $startupStage='push_setup';
    require_once __DIR__ . '/push.php';
    geb_push_setup($pdo);
    $startupStage='meet_setup';
    require_once __DIR__ . '/meet.php';
    geb_meet_setup($pdo);
    $startupStage='meet_oauth_setup';
    require_once __DIR__ . '/meet-oauth.php';
    mo_setup($pdo);
    $startupStage='media_setup';
    require_once __DIR__ . '/media.php';
    media_setup($pdo);
    $startupStage='request';
    $vapidPublicKey='';
    try { $vapidPublicKey=geb_push_key($dir)['public']; } catch(Throwable $e) { error_log('ChatGEB Web Push indisponível: '.get_class($e)); }
    if (empty($_SESSION['google_nonce'])) $_SESSION['google_nonce']=bin2hex(random_bytes(24));
    $method=$_SERVER['REQUEST_METHOD'] ?? 'GET';
    if($method==='GET'){
        if(($_GET['action']??'')==='meet_connect') mo_connect($pdo,$key);
        if(isset($_GET['state']) && (isset($_GET['code']) || isset($_GET['error']))) mo_callback($pdo,$key);
        if(($_GET['action']??'')==='attachment') media_download($pdo,$dir,(string)($_GET['id']??''));
        if(($_GET['action']??'')==='notification_info'){
            response(['ok'=>true]+chat_notification_channel($pdo,($_GET['role']??'')==='admin'));
        }
        if(($_GET['action']??'')!=='status')fail('Recurso não encontrado.',404);
        response(['ok'=>true,'googleClientId'=>chat_google_id(),'googleNonce'=>$_SESSION['google_nonce'], 'vapidPublicKey'=>$vapidPublicKey, 'csrf'=>csrf_token(),'account'=>session_user($pdo),'isAdmin'=>chat_is_admin(session_user($pdo))]);
    }
    if($method!=='POST')fail('Método não permitido.',405);
    if (str_starts_with(strtolower((string)($_SERVER['CONTENT_TYPE']??'')),'multipart/form-data')) {
        check_csrf([]);
        media_upload($pdo,$dir,$key);
    }
    $input=body();
    check_csrf($input);
    switch($input['action']??'') {
      case 'request_code':
      case 'verify_code': fail('O ChatGEB utiliza agora apenas a conta Google para entrar.',410);
      case 'google_login': chat_google_login($pdo,$dir,$input);
      case 'chat_history': chat_history($pdo,$input);
      case 'guest_profile': chat_guest_profile($pdo,$input);
      case 'guest_profile_save': chat_guest_profile_save($pdo,$input);
      case 'chat_send': chat_send($pdo,$key,$input,$dir);
      case 'meet_status': geb_meet_status($pdo,$input);
      case 'meet_request': geb_meet_request($pdo,$input,$dir);
      case 'meet_cancel': geb_meet_cancel($pdo,$input,$dir);
      case 'meet_oauth_status': mo_status($pdo,$key);
      case 'meet_oauth_configure': mo_configure($pdo,$key,$input);
      case 'admin_meet_status': geb_meet_admin_status($pdo,$input);
      case 'admin_meet_reply': geb_meet_admin_reply($pdo,$input,$dir,$key);
      case 'push_admin_test': geb_push_admin_test($pdo,$dir,$input);
      case 'push_subscribe': geb_push_register($pdo,$input);
      case 'push_unsubscribe': geb_push_unregister($pdo,$input);
      case 'admin_tags': chat_admin_tags($pdo,$input);
      case 'admin_campaign_tags': chat_admin_campaign_tags_list($pdo);
      case 'admin_campaign_preview': chat_admin_campaign_preview($pdo,$input);
      case 'admin_campaign_start': chat_admin_campaign_start($pdo,$input);
      case 'admin_campaign_step': chat_admin_campaign_step($pdo,$input,$dir);
      case 'admin_threads': chat_admin_threads($pdo,$input);
      case 'admin_history': chat_admin_history($pdo,$input);
      case 'admin_reply': chat_admin_reply($pdo,$input,$dir);
      case 'save_profile': save_profile($pdo,$input);
      case 'logout':
        $_SESSION=[];
        if(ini_get('session.use_cookies'))setcookie(session_name(),'',[
            'expires'=>time()-3600,'path'=>'/','secure'=>true,'httponly'=>true,'samesite'=>'Lax'
        ]);
        session_destroy();
        response(['ok'=>true]);
      default: fail('Recurso não encontrado.',404);
    }
} catch (Throwable $e) {
    error_log('ChatGEB backend indisponível: etapa='.($startupStage??'unknown').' classe='.get_class($e).' codigo='.(string)$e->getCode());
    fail('Serviço de autenticação indisponível. Tente novamente mais tarde.',503);
}
