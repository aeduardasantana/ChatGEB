<?php
/**
 * ChatGEB — contas Google + chat do visitante e da conta autenticada.
 * Módulo incluído APENAS por api.php, após funções de segurança e SQLite.
 * Histórico público independente da POC do Apps Script.
 */
declare(strict_types=1);
function chat_google_config(): array {
    $v = is_file(__DIR__.'/google-config.php') ? require __DIR__.'/google-config.php' : [];
    return is_array($v) ? $v : [];
}
function chat_length(string $text): int {
    $count = preg_match_all('/./us', $text);
    return $count===false ? 1000000 : $count;
}
function chat_preview(string $text): string {
    if (preg_match('/^(.{0,90})/us', $text, $m)) return $m[1];
    return '';
}
function chat_google_id(): string {
    $v = trim((string)(chat_google_config()['client_id'] ?? ''));
    return preg_match('/^[0-9]+-[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com$/D', $v) ? $v : '';
}
function chat_is_admin(?array $account): bool {
    if (!$account || empty($_SESSION['google_verified'])) return false;
    $email = strtolower((string)($account['email'] ?? ''));
    $adminEmails = chat_google_config()['admin_emails'] ?? [];
    return is_array($adminEmails) && in_array($email, array_map('strtolower', $adminEmails), true);
}
function chat_setup(PDO $db): void {
    $db->exec('CREATE TABLE IF NOT EXISTS chat_threads (
      id TEXT PRIMARY KEY, owner_type TEXT NOT NULL, owner_key TEXT NOT NULL,
      channel TEXT NOT NULL DEFAULT "institucional", created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL, UNIQUE(owner_type, owner_key, channel)
    )');
    $db->exec('CREATE TABLE IF NOT EXISTS chat_messages (
      id TEXT PRIMARY KEY, thread_id TEXT NOT NULL REFERENCES chat_threads(id) ON DELETE CASCADE,
      sender TEXT NOT NULL, body TEXT NOT NULL, created_at INTEGER NOT NULL
    )');
    $db->exec('CREATE INDEX IF NOT EXISTS idx_chat_messages_thread ON chat_messages(thread_id, created_at)');
    $db->exec('CREATE INDEX IF NOT EXISTS idx_chat_threads_update ON chat_threads(updated_at)');
    $db->exec('CREATE TABLE IF NOT EXISTS chat_limits (
      id INTEGER PRIMARY KEY AUTOINCREMENT, owner_hash TEXT NOT NULL, ip_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL
    )');
    $db->exec('CREATE INDEX IF NOT EXISTS idx_chat_limits_owner ON chat_limits(owner_hash, created_at)');
    // Migração aditiva: identificação opcional informada pelo visitante.
    $cols = array_column($db->query('PRAGMA table_info(chat_threads)')->fetchAll(), 'name');
    foreach (['guest_name','guest_email','guest_phone','device_type'] as $col) {
        if (!in_array($col,$cols,true)) {
            $db->exec("ALTER TABLE chat_threads ADD COLUMN ".$col." TEXT NOT NULL DEFAULT ''");
        }
    }
    // Compatibilidade com contas criadas na versão inicial de autenticação por e-mail.
    $columns = $db->query('PRAGMA table_info(accounts)')->fetchAll();
    $hasSub = false;
    foreach ($columns as $col) if ($col['name'] === 'google_sub') $hasSub = true;
    if (!$hasSub) $db->exec('ALTER TABLE accounts ADD COLUMN google_sub TEXT');
    $db->exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_chat_accounts_sub ON accounts(google_sub)');
}
function chat_base64url(string $encoded): string|false {
    if (!preg_match('/^[A-Za-z0-9_-]+$/D', $encoded)) return false;
    return base64_decode(strtr($encoded, '-_', '+/').str_repeat('=', (4-strlen($encoded)%4)%4), true);
}
function chat_certs(string $privateDir): array {
    $cache = $privateDir.'/google-certs.json';
    if (is_file($cache) && filemtime($cache) > time()-1800) {
        $stored = json_decode((string)file_get_contents($cache), true);
        if (is_array($stored) && count($stored)>0) return $stored;
    }
    $ctx = stream_context_create([
      'http'=>['method'=>'GET','timeout'=>6,'follow_location'=>0,'header'=>"Accept: application/json\r\n"],
      'ssl'=>['verify_peer'=>true,'verify_peer_name'=>true]
    ]);
    $raw = @file_get_contents('https://www.googleapis.com/oauth2/v1/certs', false, $ctx);
    if (!is_string($raw) || strlen($raw)>200000) throw new RuntimeException('Certificados do Google indisponíveis.');
    $value = json_decode($raw, true);
    if (!is_array($value) || count($value)<1) throw new RuntimeException('Certificados do Google inválidos.');
    @file_put_contents($cache, $raw, LOCK_EX);
    @chmod($cache, 0600);
    return $value;
}
function chat_google_issue_nonce(): string {
    $now=time();
    $pending=$_SESSION['google_pending_nonces']??[];
    if(!is_array($pending))$pending=[];
    foreach($pending as $n=>$expires)if((int)$expires<$now)unset($pending[$n]);
    while(count($pending)>=20)array_shift($pending);
    $nonce=bin2hex(random_bytes(24));
    $pending[$nonce]=$now+3600;
    $_SESSION['google_pending_nonces']=$pending;
    return $nonce;
}
function chat_google_nonce_valid(string $nonce): bool {
    if(!preg_match('/^[a-f0-9]{48}$/D',$nonce))return false;
    $pending=$_SESSION['google_pending_nonces']??[];
    if(is_array($pending) && (int)($pending[$nonce]??0)>=time())return true;
    $legacy=(string)($_SESSION['google_nonce']??'');
    return $legacy!=='' && hash_equals($legacy,$nonce);
}
function chat_verify_google(string $token, string $privateDir): array {
    $clientId = chat_google_id();
    if ($clientId==='') fail('O acesso Google ainda não foi configurado.', 503);
    if (strlen($token)>6000 || substr_count($token, '.')!==2) fail('Identidade Google inválida.', 401);
    [$h, $p, $s] = explode('.', $token);
    $header = json_decode((string)chat_base64url($h),true);
    $payload = json_decode((string)chat_base64url($p),true);
    $signature = chat_base64url($s);
    if (!is_array($header) || !is_array($payload) || !is_string($signature) ||
        ($header['alg']??'')!=='RS256' || !is_string($header['kid']??null)) fail('Identidade Google inválida.', 401);
    $certs = chat_certs($privateDir);
    $pem = $certs[$header['kid']] ?? '';
    if (!is_string($pem) || !str_contains($pem,'BEGIN CERTIFICATE')) fail('Certificado Google indisponível. Tente novamente.',503);
    if (openssl_verify($h.'.'.$p, $signature, $pem, OPENSSL_ALGO_SHA256)!==1) fail('Não foi possível validar sua conta Google.',401);
    $now=time();
    $iss=(string)($payload['iss']??'');
    $aud=$payload['aud']??'';
    $email=strtolower(trim((string)($payload['email']??'')));
    $sub=(string)($payload['sub']??'');
    $verified=$payload['email_verified']??false;
    $nonce=(string)($payload['nonce']??'');
    if(!chat_google_nonce_valid($nonce))fail('A sessão de login expirou. Atualize a página e entre novamente.',401);
    if (!in_array($iss,['accounts.google.com','https://accounts.google.com'],true) ||
        !is_string($aud) || $aud!==$clientId ||
        (int)($payload['exp']??0)<=$now || (int)($payload['iat']??0)>$now+90 ||
        !in_array($verified,[true,'true',1],true) ||
        strlen($sub)<5 || strlen($sub)>200 || !filter_var($email,FILTER_VALIDATE_EMAIL)) {
        fail('A conta Google não pôde ser confirmada.',401);
    }
    return ['sub'=>$sub,'email'=>$email,'nonce'=>$nonce,'name'=>trim((string)($payload['name']??''))];
}
function chat_merge_guest(PDO $db, string $accountId): void {
    $guest=(string)($_SESSION['guest_chat_id']??'');
    if ($guest==='') return;
    $stmt=$db->prepare('SELECT id FROM chat_threads WHERE owner_type="guest" AND owner_key=? AND channel="institucional"');
    $stmt->execute([$guest]);
    $thread=$stmt->fetchColumn();
    if (!$thread) return;
    $stmt=$db->prepare('SELECT id FROM chat_threads WHERE owner_type="account" AND owner_key=? AND channel="institucional"');
    $stmt->execute([$accountId]);
    $target=$stmt->fetchColumn();
    if ($target) {
        $db->prepare('UPDATE chat_messages SET thread_id=? WHERE thread_id=?')->execute([$target,$thread]);
        $db->prepare('UPDATE chat_threads SET updated_at=? WHERE id=?')->execute([time(),$target]);
        $db->prepare('DELETE FROM chat_threads WHERE id=?')->execute([$thread]);
    } else {
        $db->prepare('UPDATE chat_threads SET owner_type="account",owner_key=?,updated_at=? WHERE id=?')
            ->execute([$accountId,time(),$thread]);
    }
    unset($_SESSION['guest_chat_id']);
}
function chat_google_login(PDO $db, string $privateDir, array $input): never {
    $token=(string)($input['credential']??'');
    $google=chat_verify_google($token,$privateDir);
    $db->exec('BEGIN IMMEDIATE TRANSACTION');
    try {
        $q=$db->prepare('SELECT id FROM accounts WHERE google_sub=?');
        $q->execute([$google['sub']]);
        $accountId=$q->fetchColumn();
        if (!$accountId) {
            $q=$db->prepare('SELECT id,google_sub,verified_at FROM accounts WHERE email=?');
            $q->execute([$google['email']]);
            $prior=$q->fetch();
            if ($prior) {
                // Nunca vincular contas preexistentes por uma alegação de email não verificada.
                // Para emails não-Gmail o Google pode não ser autoridade sobre a caixa externa.
                $gmail=preg_match('/@(gmail\.com|googlemail\.com)$/D',$google['email']);
                if (!$gmail || !empty($prior['google_sub']) || (int)$prior['verified_at']<1)
                    fail('Este e-mail já está cadastrado. Procure o suporte para vincular as contas.',409);
                $accountId=$prior['id'];
                $db->prepare('UPDATE accounts SET google_sub=?,updated_at=? WHERE id=?')
                  ->execute([$google['sub'],time(),$accountId]);
            } else {
                $accountId=bin2hex(random_bytes(16));
                $safeName=chat_length($google['name'])<=120?$google['name']:'';
                $db->prepare('INSERT INTO accounts(id,email,verified_at,full_name,google_sub,updated_at) VALUES(?,?,?,?,?,?)')
                  ->execute([$accountId,$google['email'],time(),$safeName,$google['sub'],time()]);
            }
        } else {
            $q=$db->prepare('SELECT id FROM accounts WHERE email=? AND id!=?');
            $q->execute([$google['email'],$accountId]);
            if (!$q->fetchColumn()) $db->prepare('UPDATE accounts SET email=?,updated_at=? WHERE id=?')->execute([$google['email'],time(),$accountId]);
        }
        // Não vincular a identificação informal do visitante à identidade Google.
        $db->commit();
    } catch (Throwable $e) {
        if ($db->inTransaction()) $db->rollBack();
        throw $e;
    }
    session_regenerate_id(true);
    $_SESSION['user_id']=$accountId;
    $_SESSION['auth_until']=time()+43200;
    $_SESSION['csrf']=bin2hex(random_bytes(24));
    $_SESSION['google_verified']=true;
    unset($_SESSION['google_pending_nonces'][$google['nonce']]);
    unset($_SESSION['google_nonce']);
    $account=session_user($db);
    response(['ok'=>true,'csrf'=>csrf_token(),'account'=>$account,'isAdmin'=>chat_is_admin($account)]);
}
function chat_owner(PDO $db): array {
    if (session_user($db)) return ['account',(string)$_SESSION['user_id']];
    if (empty($_SESSION['guest_chat_id'])) $_SESSION['guest_chat_id']=bin2hex(random_bytes(24));
    return ['guest',(string)$_SESSION['guest_chat_id']];
}
function chat_channels(): array {
    return [
      'saude'=>'GEB Saúde',
      'educacao'=>'GEB Educação',
      'empresarial'=>'GEB Empresarial',
      'inclusao'=>'GEB Inclusão',
      'tecnologia'=>'GEB Tecnologia',
      'eduarda'=>'Eduarda Bispo',
      'institucional'=>'Atendimento geral (histórico anterior)'
    ];
}
function chat_channel($raw, bool $allowLegacy=true): string {
    $ch=trim((string)$raw);
    if (!array_key_exists($ch,chat_channels()) || (!$allowLegacy && $ch==='institucional')) {
        fail('Escolha uma área do GEB para continuar.',422);
    }
    return $ch;
}
function chat_device_type(): string {
    // Tipo aproximado de aparelho, obtido pelo navegador; não serve para autenticação.
    $ua=(string)($_SERVER['HTTP_USER_AGENT']??'');
    if (($_SERVER['HTTP_SEC_CH_UA_MOBILE']??'')==='?1' ||
        preg_match('/Android|iPhone|iPad|iPod|Mobile|Tablet|Silk|Kindle/i',$ua)) return 'movel';
    return $ua===''?'desconhecido':'desktop';
}
function chat_guest_data(PDO $db,string $thread): array {
    $q=$db->prepare('SELECT guest_name,guest_email,guest_phone,device_type FROM chat_threads WHERE id=? AND owner_type="guest"');
    $q->execute([$thread]);
    $r=$q->fetch() ?: ['guest_name'=>'','guest_email'=>'','guest_phone'=>'','device_type'=>'desconhecido'];
    return [
      'name'=>(string)$r['guest_name'],'email'=>(string)$r['guest_email'],
      'phone'=>(string)$r['guest_phone'],'device'=>(string)$r['device_type']
    ];
}
function chat_guest_profile(PDO $db,array $input): never {
    if (session_user($db)) fail('Identificação disponível somente para visitantes.',403);
    $thread=chat_thread($db,true,chat_channel($input['channel']??''));
    $db->prepare('UPDATE chat_threads SET device_type=? WHERE id=? AND owner_type="guest"')
       ->execute([chat_device_type(),$thread]);
    response(['ok'=>true,'visitorCode'=>strtoupper(substr($thread,0,6)),
      'profile'=>chat_guest_data($db,$thread)]);
}
function chat_guest_profile_save(PDO $db,array $input): never {
    if (session_user($db)) fail('Identificação disponível somente para visitantes.',403);
    $name=trim((string)($input['name']??''));
    $email=strtolower(trim((string)($input['email']??'')));
    $phone=trim((string)($input['phone']??''));
    $name=preg_replace('/\\s+/u',' ',$name) ?: '';
    if (chat_length($name)>90 || preg_match('/[<>\\x00-\\x1F]/u',$name))
        fail('Informe um nome com até 90 caracteres, sem símbolos inválidos.');
    if ($email!=='' && (strlen($email)>254 || !filter_var($email,FILTER_VALIDATE_EMAIL)))
        fail('Confira o e-mail informado.');
    if ($phone!=='' && (!preg_match('/^[+0-9() .-]{8,25}$/D',$phone) ||
        strlen(preg_replace('/\\D/','',$phone))<8 ||
        strlen(preg_replace('/\\D/','',$phone))>15))
        fail('Confira o telefone, incluindo DDD e DDI quando necessário.');
    $thread=chat_thread($db,true,chat_channel($input['channel']??''));
    $db->prepare('UPDATE chat_threads SET guest_name=?,guest_email=?,guest_phone=?,device_type=? WHERE id=? AND owner_type="guest"')
       ->execute([$name,$email,$phone,chat_device_type(),$thread]);
    response(['ok'=>true,'visitorCode'=>strtoupper(substr($thread,0,6)),
      'profile'=>chat_guest_data($db,$thread)]);
}
function chat_thread(PDO $db, bool $create, string $channel): ?string {
    [$type,$key]=chat_owner($db);
    $q=$db->prepare('SELECT id FROM chat_threads WHERE owner_type=? AND owner_key=? AND channel=?');
    $q->execute([$type,$key,$channel]);
    $id=$q->fetchColumn();
    if ($id) return (string)$id;
    if (!$create) return null;
    $id=bin2hex(random_bytes(16));
    $db->prepare('INSERT OR IGNORE INTO chat_threads(id,owner_type,owner_key,channel,created_at,updated_at) VALUES(?,?,?,?,?,?)')
       ->execute([$id,$type,$key,$channel,time(),time()]);
    $q->execute([$type,$key,$channel]);
    return (string)$q->fetchColumn();
}
function chat_messages(PDO $db, string $thread): array {
    $q=$db->prepare('SELECT m.id,m.sender,m.body,m.created_at,a.id attachment_id,a.name attachment_name,a.mime attachment_mime,a.size attachment_size,a.credit attachment_credit
        FROM chat_messages m LEFT JOIN chat_attachments a ON a.message_id=m.id
        WHERE m.thread_id=? ORDER BY m.created_at DESC,m.rowid DESC LIMIT 150');
    $q->execute([$thread]);
    return array_map(static fn($x)=>['id'=>$x['id'],'sender'=>$x['sender'],'body'=>$x['body'],'time'=>(int)$x['created_at'],
      'attachment'=>$x['attachment_id']?['id'=>$x['attachment_id'],'name'=>$x['attachment_name'],'mime'=>$x['attachment_mime'],'size'=>(int)$x['attachment_size'],'credit'=>$x['attachment_credit']]:null],array_reverse($q->fetchAll()));
}
function chat_history(PDO $db,array $input): never {
    $channel=chat_channel($input['channel']??'');
    $thread=chat_thread($db,false,$channel);
    response(['ok'=>true,'channel'=>$channel,'messages'=>$thread?chat_messages($db,$thread):[],'authenticated'=>!!session_user($db)]);
}
function chat_welcome_message(string $channel): string {
    $messages=[
      'saude'=>'Olá! Boas-vindas ao GEB Saúde. Sua mensagem foi registrada. A equipe poderá dar continuidade ao atendimento por aqui.',
      'educacao'=>'Olá! Boas-vindas ao GEB Educação. Sua mensagem foi registrada. Se desejar, informe o curso ou assunto de interesse.',
      'empresarial'=>'Olá! Boas-vindas ao GEB Empresarial. Sua mensagem foi registrada. Se desejar, conte brevemente sobre a necessidade da sua empresa.',
      'inclusao'=>'Olá! Boas-vindas ao GEB Inclusão. Sua mensagem foi registrada. Conte como podemos ajudar e informe suas preferências de comunicação, se desejar.',
      'tecnologia'=>'Olá! Boas-vindas ao GEB Tecnologia. Sua mensagem foi registrada. Se desejar, descreva o projeto ou a necessidade de suporte.',
      'eduarda'=>'Olá! Boas-vindas ao canal de Eduarda Bispo. Sua mensagem foi registrada. Este é um aviso automático de recebimento. O atendimento continuará por esta conversa.'
    ];
    return $messages[$channel]??'';
}
function chat_send(PDO $db, string $key, array $input, string $privateDir, ?array $attachment=null): never {
    $channel=chat_channel($input['channel']??'');
    $body=trim((string)($input['message']??''));
    $length=chat_length($body);
    if ($length<1 || $length>1500 || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F]/u',$body))
        fail('Escreva uma mensagem com até 1.500 caracteres.');
    [$type,$owner]=chat_owner($db);
    $now=time();
    $hash=hash_hmac('sha256',$type.':'.$owner.':'.$channel,$key);
    $ipHash=hash_hmac('sha256',(string)($_SERVER['REMOTE_ADDR']??'unknown'),$key);
    $db->exec('BEGIN IMMEDIATE TRANSACTION');
    try {
        $db->prepare('DELETE FROM chat_limits WHERE created_at<?')->execute([$now-86400]);
        $q=$db->prepare('SELECT count(*) FROM chat_limits WHERE owner_hash=? AND created_at>?');
        $q->execute([$hash,$now-60]);
        if ((int)$q->fetchColumn()>=6) { $db->rollBack(); fail('Muitas mensagens em sequência. Aguarde um minuto.',429); }
        $q->execute([$hash,$now-86400]);
        if ((int)$q->fetchColumn()>=($type==='guest'?40:150)) { $db->rollBack(); fail('Limite diário de mensagens alcançado.',429); }
        $q=$db->prepare('SELECT count(*) FROM chat_limits WHERE ip_hash=? AND created_at>?');
        $q->execute([$ipHash,$now-86400]);
        if ((int)$q->fetchColumn()>=250) { $db->rollBack(); fail('Limite diário de mensagens neste acesso alcançado.',429); }
        $thread=chat_thread($db,true,$channel);
        $db->prepare('INSERT INTO chat_limits(owner_hash,ip_hash,created_at) VALUES(?,?,?)')->execute([$hash,$ipHash,$now]);
        $first=$db->prepare('SELECT 1 FROM chat_messages WHERE thread_id=? AND sender="visitor" LIMIT 1');
        $first->execute([$thread]);
        $isFirst=!$first->fetchColumn();
        $messageId=bin2hex(random_bytes(16));
        $db->prepare('INSERT INTO chat_messages(id,thread_id,sender,body,created_at) VALUES(?, ?,"visitor",?,?)')
          ->execute([$messageId,$thread,$body,$now]);
        if ($attachment) media_attach($db,$messageId,$attachment);
        if ($isFirst) {
            $welcome=chat_welcome_message($channel);
            if ($welcome!=='') {
                $db->prepare('INSERT INTO chat_messages(id,thread_id,sender,body,created_at) VALUES(?,?,"automatic",?,?)')
                   ->execute([bin2hex(random_bytes(16)),$thread,$welcome,$now]);
            }
        }
        $db->prepare('UPDATE chat_threads SET updated_at=?,device_type=? WHERE id=?')->execute([$now,chat_device_type(),$thread]);
        $db->commit();
    } catch(Throwable $e) {
        if ($db->inTransaction()) $db->rollBack();
        throw $e;
    }
    geb_push_notify($db,$privateDir,'admin');
    response(['ok'=>true,'messages'=>chat_messages($db,$thread)]);
}
function chat_require_admin(PDO $db): void {
    if (!chat_is_admin(session_user($db))) fail('Acesso restrito à equipe autorizada.',403);
}
function chat_admin_threads(PDO $db,array $input): never {
    chat_require_admin($db);
    chat_campaign_schema($db);
    $selected=trim((string)($input['channel']??''));
    if($selected!=='')chat_channel($selected);
    $rows=$db->query('SELECT t.id,t.owner_type,t.channel,t.updated_at,
        t.guest_name,t.guest_email,t.guest_phone,t.device_type,
        (SELECT m.body FROM chat_messages m WHERE m.thread_id=t.id AND m.sender!="automatic" ORDER BY m.created_at DESC,m.rowid DESC LIMIT 1) last_message,
        (SELECT m.id FROM chat_messages m WHERE m.thread_id=t.id AND m.sender!="automatic" ORDER BY m.created_at DESC,m.rowid DESC LIMIT 1) last_id,
        (SELECT m.sender FROM chat_messages m WHERE m.thread_id=t.id AND m.sender!="automatic" ORDER BY m.created_at DESC,m.rowid DESC LIMIT 1) last_sender,
        (SELECT c.status FROM chat_meet_requests c WHERE c.thread_id=t.id) meet_status,
        (SELECT c.updated_at FROM chat_meet_requests c WHERE c.thread_id=t.id) meet_at,
        a.full_name,a.email FROM chat_threads t
        LEFT JOIN accounts a ON (t.owner_type="account" AND t.owner_key=a.id)
        WHERE EXISTS(SELECT 1 FROM chat_messages m2 WHERE m2.thread_id=t.id)
           OR t.guest_name<>"" OR t.guest_email<>"" OR t.guest_phone<>""
           OR EXISTS(SELECT 1 FROM chat_meet_requests cm WHERE cm.thread_id=t.id)
        ORDER BY t.updated_at DESC LIMIT 80')->fetchAll();
    $rows=$selected===''?$rows:array_values(array_filter($rows,static fn($r)=>$r['channel']===$selected));
    response(['ok'=>true,'threads'=>array_map(static function($x) use ($db) {
      $guest=$x['owner_type']==='guest';
      $code=strtoupper(substr((string)$x['id'],0,6));
      return [
        'tags'=>chat_thread_tag_values($db,(string)$x['id']),
        'id'=>$x['id'],'name'=>$guest?'Visitante #'.$code:($x['full_name']?:$x['email']),
        'visitorCode'=>$guest?$code:'',
        'contactName'=>$guest?(string)$x['guest_name']:'',
        'email'=>$guest?(string)$x['guest_email']:(string)$x['email'],
        'phone'=>$guest?(string)$x['guest_phone']:'',
        'device'=>$x['device_type']==='movel'?'Dispositivo móvel':($x['device_type']==='desktop'?'Computador':'Não identificado'),
        'identityVerified'=>!$guest,
        'channel'=>$x['channel'],'preview'=>chat_preview((string)$x['last_message']),
        'lastId'=>(string)$x['last_id'],'lastSender'=>(string)$x['last_sender'],
        'meetStatus'=>(string)($x['meet_status']??'none'),'meetAt'=>(int)($x['meet_at']??0),
        'time'=>(int)$x['updated_at']
      ];
    },$rows)]);
}
function chat_admin_history(PDO $db, array $input): never {
    chat_require_admin($db);
    $thread=(string)($input['thread']??'');
    if (!preg_match('/^[a-f0-9]{32}$/D',$thread)) fail('Conversa inválida.');
    $q=$db->prepare('SELECT id FROM chat_threads WHERE id=?');$q->execute([$thread]);
    if (!$q->fetchColumn()) fail('Conversa não encontrada.',404);
    response(['ok'=>true,'messages'=>chat_messages($db,$thread)]);
}
function chat_admin_reply(PDO $db, array $input, string $privateDir): never {
    chat_require_admin($db);
    $thread=(string)($input['thread']??'');
    $body=trim((string)($input['message']??''));
    if (!preg_match('/^[a-f0-9]{32}$/D',$thread) || chat_length($body)<1 || chat_length($body)>1500)
        fail('Informe uma resposta com até 1.500 caracteres.');
    $q=$db->prepare('SELECT id,owner_type,owner_key FROM chat_threads WHERE id=?');$q->execute([$thread]);
    $owner=$q->fetch();
    if (!$owner) fail('Conversa não encontrada.',404);
    $db->prepare('INSERT INTO chat_messages(id,thread_id,sender,body,created_at) VALUES(?, ?,"operator",?,?)')
       ->execute([bin2hex(random_bytes(16)),$thread,$body,time()]);
    $db->prepare('UPDATE chat_threads SET updated_at=? WHERE id=?')->execute([time(),$thread]);
    geb_push_notify($db,$privateDir,'chat',(string)$owner['owner_type'],(string)$owner['owner_key']);
    response(['ok'=>true,'messages'=>chat_messages($db,$thread)]);
}

/** Retorna somente a área da última entrada autorizada, sem conteúdo de mensagens. */
function chat_notification_channel(PDO $db, bool $admin): array {
    if ($admin) {
        if (!chat_is_admin(session_user($db))) return [];
        $q=$db->query('SELECT t.channel,m.id FROM chat_messages m JOIN chat_threads t ON t.id=m.thread_id
            WHERE m.sender="visitor" ORDER BY m.created_at DESC,m.rowid DESC LIMIT 1');
    } else {
        [$type,$owner]=chat_owner($db);
        $q=$db->prepare('SELECT t.channel,m.id FROM chat_messages m JOIN chat_threads t ON t.id=m.thread_id
            WHERE t.owner_type=? AND t.owner_key=? AND m.sender="operator"
            ORDER BY m.created_at DESC,m.rowid DESC LIMIT 1');
        $q->execute([$type,$owner]);
    }
    $row=$q->fetch();
    $channel=(string)($row['channel']??'');
    return array_key_exists($channel,chat_channels()) && $channel!=='institucional'
        ? ['channel'=>$channel,'id'=>(string)$row['id']] : [];
}

/* Marcadores e campanhas administrativas do ChatGEB. */
function chat_campaign_schema(PDO $db): void {
    $db->exec('CREATE TABLE IF NOT EXISTS chat_thread_tags (
      thread_id TEXT NOT NULL, tag TEXT NOT NULL, PRIMARY KEY(thread_id,tag),
      FOREIGN KEY(thread_id) REFERENCES chat_threads(id) ON DELETE CASCADE)');
    $db->exec('CREATE INDEX IF NOT EXISTS idx_chat_tag ON chat_thread_tags(tag)');
    $db->exec('CREATE TABLE IF NOT EXISTS chat_campaigns (
      id TEXT PRIMARY KEY, body TEXT NOT NULL, created_at INTEGER NOT NULL)');
    $db->exec('CREATE TABLE IF NOT EXISTS chat_campaign_recipients (
      campaign_id TEXT NOT NULL, thread_id TEXT NOT NULL, sent_at INTEGER,
      PRIMARY KEY(campaign_id,thread_id))');
}
function chat_admin_tags(PDO $db,array $input): never {
    chat_require_admin($db); chat_campaign_schema($db);
    $thread=(string)($input['thread']??'');
    if (!preg_match('/^[a-f0-9]{32}$/D',$thread)) fail('Conversa inválida.');
    $q=$db->prepare('SELECT id FROM chat_threads WHERE id=?');$q->execute([$thread]);
    if (!$q->fetchColumn()) fail('Conversa não encontrada.',404);
    $raw=$input['tags']??[];
    if (!is_array($raw) || count($raw)>10) fail('Use até 10 marcadores.');
    $tags=[];
    foreach($raw as $tag) {
      if (!is_string($tag)) fail('Marcador inválido.');
      $tag=trim($tag);
      if ($tag==='') continue;
      if (chat_length($tag)>40 || preg_match('/[<>\\x00-\\x1F]/u',$tag)) fail('Marcador inválido.');
      $tags[]=$tag;
    }
    $tags=array_values(array_unique($tags));
    $db->beginTransaction();
    try {
      $db->prepare('DELETE FROM chat_thread_tags WHERE thread_id=?')->execute([$thread]);
      $s=$db->prepare('INSERT INTO chat_thread_tags(thread_id,tag) VALUES(?,?)');
      foreach($tags as $tag)$s->execute([$thread,$tag]);
      $db->commit();
    } catch(Throwable $e){if($db->inTransaction())$db->rollBack();throw $e;}
    response(['ok'=>true,'tags'=>$tags]);
}
function chat_admin_campaign_preview(PDO $db,array $input): never {
    chat_require_admin($db); chat_campaign_schema($db);
    $channel=trim((string)($input['channel']??''));
    if($channel!=='')chat_channel($channel);
    $tag=trim((string)($input['tag']??''));
    if(chat_length($tag)>40)fail('Marcador inválido.');
    $sql='SELECT t.id FROM chat_threads t WHERE EXISTS
      (SELECT 1 FROM chat_messages m WHERE m.thread_id=t.id AND m.sender="visitor")';
    $args=[];
    if($channel!==''){$sql.=' AND t.channel=?';$args[]=$channel;}
    if($tag!==''){$sql.=' AND EXISTS(SELECT 1 FROM chat_thread_tags g WHERE g.thread_id=t.id AND g.tag=?)';$args[]=$tag;}
    $sql.=' ORDER BY t.id LIMIT 5001';
    $q=$db->prepare($sql);$q->execute($args);$ids=$q->fetchAll(PDO::FETCH_COLUMN);
    if(count($ids)>5000)fail('Selecione uma área ou marcador para limitar o envio a 5.000 conversas.');
    $token=bin2hex(random_bytes(24));
    $_SESSION['chat_campaign_preview']=['token'=>$token,'ids'=>$ids,'expires'=>time()+600];
    $tags=$db->query('SELECT DISTINCT tag FROM chat_thread_tags ORDER BY tag')->fetchAll(PDO::FETCH_COLUMN);
    response(['ok'=>true,'count'=>count($ids),'token'=>$token,'tags'=>$tags]);
}
function chat_admin_campaign_tags_list(PDO $db): never {
    chat_require_admin($db); chat_campaign_schema($db);
    response(['ok'=>true,'tags'=>$db->query('SELECT DISTINCT tag FROM chat_thread_tags ORDER BY tag')->fetchAll(PDO::FETCH_COLUMN)]);
}
function chat_admin_campaign_start(PDO $db,array $input): never {
    chat_require_admin($db); chat_campaign_schema($db);
    $p=$_SESSION['chat_campaign_preview']??null;
    $token=(string)($input['token']??'');
    if (!$p || time()>$p['expires'] || !hash_equals($p['token'],$token)) fail('Atualize a prévia antes de enviar.');
    $body=trim((string)($input['message']??''));
    if(chat_length($body)<1 || chat_length($body)>1500 || preg_match('/[\\x00-\\x08\\x0B\\x0C\\x0E-\\x1F]/u',$body))
      fail('Escreva uma mensagem com até 1.500 caracteres.');
    if(!$p['ids'])fail('Nenhum destinatário selecionado.');
    $id=bin2hex(random_bytes(16));
    $db->beginTransaction();
    try {
      $db->prepare('INSERT INTO chat_campaigns(id,body,created_at) VALUES(?,?,?)')->execute([$id,$body,time()]);
      $q=$db->prepare('INSERT INTO chat_campaign_recipients(campaign_id,thread_id) VALUES(?,?)');
      foreach($p['ids'] as $thread)$q->execute([$id,$thread]);
      $db->commit();
    } catch(Throwable $e){if($db->inTransaction())$db->rollBack();throw $e;}
    unset($_SESSION['chat_campaign_preview']);
    response(['ok'=>true,'campaign'=>$id,'total'=>count($p['ids'])]);
}
function chat_admin_campaign_step(PDO $db,array $input,string $privateDir): never {
    chat_require_admin($db); chat_campaign_schema($db);
    $id=(string)($input['campaign']??'');
    if(!preg_match('/^[a-f0-9]{32}$/D',$id))fail('Campanha inválida.');
    $db->exec('BEGIN IMMEDIATE TRANSACTION');
    try {
      $q=$db->prepare('SELECT body FROM chat_campaigns WHERE id=?');$q->execute([$id]);$body=$q->fetchColumn();
      if($body===false){$db->rollBack();fail('Campanha não encontrada.',404);}
      $q=$db->prepare('SELECT r.thread_id,t.owner_type,t.owner_key FROM chat_campaign_recipients r
        LEFT JOIN chat_threads t ON t.id=r.thread_id WHERE r.campaign_id=? AND r.sent_at IS NULL LIMIT 1');
      $q->execute([$id]);$row=$q->fetch();
      if($row) {
        $now=time();
        if($row['owner_type']!==null){
          $db->prepare('INSERT INTO chat_messages(id,thread_id,sender,body,created_at) VALUES(?,?,"operator",?,?)')
            ->execute([bin2hex(random_bytes(16)),$row['thread_id'],$body,$now]);
          $db->prepare('UPDATE chat_threads SET updated_at=? WHERE id=?')->execute([$now,$row['thread_id']]);
        }
        $db->prepare('UPDATE chat_campaign_recipients SET sent_at=? WHERE campaign_id=? AND thread_id=?')
          ->execute([$now,$id,$row['thread_id']]);
      }
      $q=$db->prepare('SELECT count(*) total,count(sent_at) done FROM chat_campaign_recipients WHERE campaign_id=?');
      $q->execute([$id]);$counts=$q->fetch();$db->commit();
    } catch(Throwable $e){if($db->inTransaction())$db->rollBack();throw $e;}
    if($row && $row['owner_type']!==null)geb_push_notify($db,$privateDir,'chat',(string)$row['owner_type'],(string)$row['owner_key']);
    response(['ok'=>true,'done'=>(int)$counts['done'],'total'=>(int)$counts['total']]);
}

function chat_thread_tag_values(PDO $db,string $thread): array {
    $q=$db->prepare('SELECT tag FROM chat_thread_tags WHERE thread_id=? ORDER BY tag');
    $q->execute([$thread]);return $q->fetchAll(PDO::FETCH_COLUMN);
}
