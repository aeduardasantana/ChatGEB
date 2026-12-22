<?php
/**
 * ChatGEB — Web Push sem serviços pagos, mensagens SEM conteúdo sensível.
 * Usar somente por api.php, depois de suas funções de autenticação/CSRF.
 * Notificações genéricas: o servidor nunca envia o corpo do chat para o push provider.
 */
declare(strict_types=1);
function geb_push_b64(string $data): string {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}
function geb_push_key(string $dir): array {
    if (!extension_loaded('openssl')) throw new RuntimeException('OpenSSL não está disponível.');
    $path = $dir . '/push-vapid.pem';
    $mutex = fopen($dir . '/push-vapid.lock', 'c');
    if (!$mutex || !flock($mutex, LOCK_EX)) throw new RuntimeException('Falha ao iniciar chaves Push.');
    try {
        if (!is_file($path)) {
            $private = openssl_pkey_new(['private_key_type'=>OPENSSL_KEYTYPE_EC,'curve_name'=>'prime256v1']);
            if (!$private || !openssl_pkey_export($private, $pem)) throw new RuntimeException('Falha ao criar chave Push.');
            $temp = $path . '.new-' . bin2hex(random_bytes(5));
            if (file_put_contents($temp, $pem, LOCK_EX) === false) throw new RuntimeException('Falha ao salvar chave Push.');
            @chmod($temp, 0600);
            if (!rename($temp, $path)) throw new RuntimeException('Falha ao proteger chave Push.');
        }
        $pem = file_get_contents($path);
        $private = $pem ? openssl_pkey_get_private($pem) : false;
        if (!$private) throw new RuntimeException('Chave Push inválida.');
        $details = openssl_pkey_get_details($private);
        $ec = $details['ec'] ?? [];
        if (!isset($ec['x'],$ec['y']) || strlen($ec['x']) !== 32 || strlen($ec['y']) !== 32) {
            throw new RuntimeException('Chave Push incompatível.');
        }
        return ['private'=>$private, 'public'=>geb_push_b64("\x04".$ec['x'].$ec['y'])];
    } finally {
        flock($mutex, LOCK_UN); fclose($mutex);
    }
}
function geb_push_setup(PDO $db): void {
    $db->exec('CREATE TABLE IF NOT EXISTS push_subscriptions (
      endpoint TEXT PRIMARY KEY,
      role TEXT NOT NULL,
      owner_type TEXT NOT NULL,
      owner_key TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    )');
    $db->exec('CREATE INDEX IF NOT EXISTS idx_push_owner ON push_subscriptions(role, owner_type, owner_key)');
}
function geb_push_valid_endpoint(string $endpoint): bool {
    if (strlen($endpoint) > 2048 || preg_match('/[\x00-\x20]/', $endpoint) || str_contains($endpoint, chr(92))) return false;
    $p = parse_url($endpoint);
    if (!is_array($p) || strtolower((string)($p['scheme']??'')) !== 'https') return false;
    if (!empty($p['user']) || !empty($p['pass']) || !empty($p['fragment']) || isset($p['port'])) return false;
    $host = strtolower((string)($p['host'] ?? ''));
    // Allowlist para evitar SSRF com endpoints enviados por usuários.
    if (in_array($host, ['fcm.googleapis.com','updates.push.services.mozilla.com','web.push.apple.com'], true)) return true;
    if (preg_match('/^[a-z0-9-]+\.push\.apple\.com$/D',$host)) return true;
    if (preg_match('/^[a-z0-9-]+\.notify\.windows\.com$/D',$host)) return true;
    return false;
}
function geb_push_register(PDO $db, array $input): never {
    $endpoint=(string)($input['endpoint']??'');
    if (!geb_push_valid_endpoint($endpoint)) fail('Serviço de notificações não suportado neste navegador.',400);
    $role=(string)($input['role']??'chat');
    if ($role==='admin') {
        if (!chat_is_admin(session_user($db))) fail('Acesso da equipe não autorizado.',403);
        $type='account';$owner=(string)$_SESSION['user_id'];
    } else if ($role==='chat') {
        [$type,$owner] = chat_owner($db);
    } else fail('Tipo de notificação inválido.');
    $db->prepare('INSERT INTO push_subscriptions (endpoint,role,owner_type,owner_key,created_at,updated_at)
      VALUES(?,?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET role=excluded.role,
      owner_type=excluded.owner_type,owner_key=excluded.owner_key,updated_at=excluded.updated_at')
      ->execute([$endpoint,$role,$type,$owner,time(),time()]);
    response(['ok'=>true,'message'=>'Notificações ativadas neste dispositivo.']);
}
function geb_push_unregister(PDO $db,array $input): never {
    $endpoint=(string)($input['endpoint']??'');
    if (strlen($endpoint)>2048) fail('Identificador inválido.');
    // Endpoint é revogado apenas pelo navegador que o possui.
    if ($endpoint!=='') $db->prepare('DELETE FROM push_subscriptions WHERE endpoint=?')->execute([$endpoint]);
    response(['ok'=>true]);
}
function geb_push_der_to_jose(string $der): string|false {
    $pos=0;
    $n=strlen($der);
    if ($n<8 || ord($der[$pos++])!==0x30) return false;
    $length=ord($der[$pos++]);
    if ($length & 0x80) {
        $num=$length & 0x7f;
        if ($num>2 || $num<1 || $pos+$num>$n) return false;
        $length=0; for ($i=0;$i<$num;$i++) $length=($length<<8)|ord($der[$pos++]);
    }
    if ($pos+$length!==$n) return false;
    $parts=[];
    for ($j=0;$j<2;$j++) {
        if ($pos+2>$n || ord($der[$pos++])!==0x02) return false;
        $l=ord($der[$pos++]);
        if ($l<1 || $l>33 || $pos+$l>$n) return false;
        $v=substr($der,$pos,$l);$pos+=$l;
        $v=ltrim($v,"\x00");
        if (strlen($v)>32) return false;
        $parts[]=str_pad($v,32,"\x00",STR_PAD_LEFT);
    }
    return implode('', $parts);
}
function geb_push_token(string $endpoint, array $keys): string {
    $u=parse_url($endpoint);
    $aud='https://'.strtolower($u['host']);
    $header=geb_push_b64(json_encode(['typ'=>'JWT','alg'=>'ES256']));
    $payload=geb_push_b64(json_encode([
       'aud'=>$aud,'exp'=>time()+1800,'sub'=>'mailto:grupoeduardabispo@gmail.com'
    ]));
    $base=$header.'.'.$payload;
    if (!openssl_sign($base,$der,$keys['private'],OPENSSL_ALGO_SHA256)) throw new RuntimeException('Assinatura Push indisponível.');
    $signature=geb_push_der_to_jose($der);
    if ($signature===false) throw new RuntimeException('Falha na assinatura Push.');
    return $base.'.'.geb_push_b64($signature);
}
function geb_push_send_one(string $endpoint, array $keys): int {
    if (!geb_push_valid_endpoint($endpoint)) return 400;
    $token=geb_push_token($endpoint,$keys);
    $headers=[
        'Authorization: vapid t='.$token.', k='.$keys['public'],
        'TTL: 300',
        'Urgency: normal',
        'Content-Length: 0'
    ];
    if (function_exists('curl_init')) {
        $curl=curl_init($endpoint);
        if ($curl===false) return 0;
        curl_setopt_array($curl,[CURLOPT_POST=>true,CURLOPT_POSTFIELDS=>'',CURLOPT_HTTPHEADER=>$headers,
          CURLOPT_RETURNTRANSFER=>true,CURLOPT_CONNECTTIMEOUT=>2,CURLOPT_TIMEOUT=>4,
          CURLOPT_FOLLOWLOCATION=>false,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2]);
        curl_exec($curl);
        $status=(int)curl_getinfo($curl,CURLINFO_HTTP_CODE);
        curl_close($curl);
        return $status;
    }
    // Hospedagem com allow_url_fopen, caso a extensão cURL não esteja disponível.
    $ctx=stream_context_create([
      'http'=>['method'=>'POST','header'=>implode("\r\n",$headers),'content'=>'','timeout'=>3,'ignore_errors'=>true,'follow_location'=>0],
      'ssl'=>['verify_peer'=>true,'verify_peer_name'=>true]
    ]);
    @file_get_contents($endpoint,false,$ctx);
    $headers=$http_response_header??[];
    if ($headers && preg_match('/HTTP\/\S+\s+(\d{3})/',(string)$headers[0],$m)) return (int)$m[1];
    return 0;
}
function geb_push_notify(PDO $db,string $privateDir,string $role,string $ownerType='',string $ownerKey=''): void {
    try {
        if ($role==='admin') {
            $allowed=chat_google_config()['admin_emails']??[];
            if (!is_array($allowed)||!count($allowed)) return;
            $s=$db->prepare('SELECT p.endpoint FROM push_subscriptions p
              INNER JOIN accounts a ON p.owner_key=a.id
              WHERE p.role="admin" AND p.owner_type="account" AND lower(a.email) IN ('.implode(',',array_fill(0,count($allowed),'?')).')
              ORDER BY p.updated_at DESC LIMIT 12');
            $s->execute(array_map('strtolower',$allowed));
        } else {
            $s=$db->prepare('SELECT endpoint FROM push_subscriptions
                 WHERE role="chat" AND owner_type=? AND owner_key=? ORDER BY updated_at DESC LIMIT 12');
            $s->execute([$ownerType,$ownerKey]);
        }
        $endpoints=$s->fetchAll(PDO::FETCH_COLUMN);
        if (!$endpoints) return;
        $keys=geb_push_key($privateDir);
        foreach ($endpoints as $endpoint) {
            $status=geb_push_send_one((string)$endpoint,$keys);
            if ($status===404||$status===410) $db->prepare('DELETE FROM push_subscriptions WHERE endpoint=?')->execute([$endpoint]);
            else if ($status<200||$status>=300) error_log('ChatGEB push HTTP: '.(int)$status);
        }
    } catch(Throwable $error) {
        // A notificação jamais impede o envio da mensagem.
        error_log('ChatGEB push indisponível: '.get_class($error));
    }
}

function geb_push_admin_test(PDO $db,string $privateDir,array $input): never {
    chat_require_admin($db);
    $endpoint=(string)($input['endpoint']??'');
    if (!geb_push_valid_endpoint($endpoint)) fail('Inscrição de notificações inválida.',400);
    $q=$db->prepare('SELECT 1 FROM push_subscriptions WHERE endpoint=? AND role="admin" AND owner_type="account" AND owner_key=?');
    $q->execute([$endpoint,(string)($_SESSION['user_id']??'')]);
    if (!$q->fetchColumn()) fail('Ative os avisos da administração neste navegador.',409);
    if (time()-(int)($_SESSION['push_test_at']??0)<10) fail('Aguarde alguns segundos antes de testar novamente.',429);
    $_SESSION['push_test_at']=time();
    $status=geb_push_send_one($endpoint,geb_push_key($privateDir));
    if ($status===404 || $status===410) {
        $db->prepare('DELETE FROM push_subscriptions WHERE endpoint=?')->execute([$endpoint]);
        fail('A inscrição expirou. Ative os avisos novamente.',409);
    }
    if ($status<200 || $status>=300) fail('O serviço de notificações recusou o teste (HTTP '.$status.'). Verifique a conexão da hospedagem.',502);
    response(['ok'=>true]);
}
