<?php
declare(strict_types=1);
/* Google Meet OAuth. Configuração e tokens ficam no SQLite privado da hospedagem. */
const MEET_REDIRECT='https://chatgeb.compassrosesystems.com.br/api.php';
function mo_setup(PDO $db): void {
    $db->exec('CREATE TABLE IF NOT EXISTS meet_oauth_config (id INTEGER PRIMARY KEY CHECK(id=1), secret TEXT NOT NULL)');
    $db->exec('CREATE TABLE IF NOT EXISTS meet_oauth_tokens (admin_id TEXT PRIMARY KEY, token TEXT NOT NULL)');
}
function mo_seal(string $value,string $key): string {
    $iv=random_bytes(12);$tag='';
    $encrypted=openssl_encrypt($value,'aes-256-gcm',hash('sha256',$key,true),OPENSSL_RAW_DATA,$iv,$tag);
    if ($encrypted===false) fail('Criptografia indisponível.',503);
    return base64_encode($iv.$tag.$encrypted);
}
function mo_open(string $value,string $key): string {
    $raw=base64_decode($value,true);
    if ($raw===false || strlen($raw)<29) return '';
    $plain=openssl_decrypt(substr($raw,28),'aes-256-gcm',hash('sha256',$key,true),OPENSSL_RAW_DATA,substr($raw,0,12),substr($raw,12,16));
    return is_string($plain)?$plain:'';
}
function mo_secret(PDO $db,string $key): string {
    $value=$db->query('SELECT secret FROM meet_oauth_config WHERE id=1')->fetchColumn();
    return $value?mo_open((string)$value,$key):'';
}
function mo_token(PDO $db,string $key): array {
    $q=$db->prepare('SELECT token FROM meet_oauth_tokens WHERE admin_id=?');
    $q->execute([(string)($_SESSION['user_id']??'')]);
    $raw=$q->fetchColumn();
    $token=$raw?json_decode(mo_open((string)$raw,$key),true):null;
    return is_array($token)?$token:[];
}
function mo_save_token(PDO $db,string $key,array $token): void {
    $q=$db->prepare('INSERT INTO meet_oauth_tokens(admin_id,token) VALUES(?,?)
      ON CONFLICT(admin_id) DO UPDATE SET token=excluded.token');
    $q->execute([(string)$_SESSION['user_id'],mo_seal(json_encode($token,JSON_THROW_ON_ERROR),$key)]);
}
function mo_http(string $url,?array $data=null,string $bearer='',bool $json=false): array {
    $headers=['Accept: application/json'];
    if ($bearer!=='') $headers[]='Authorization: Bearer '.$bearer;
    $options=['method'=>$data===null?'GET':'POST','timeout'=>12,'follow_location'=>0,'ignore_errors'=>true];
    if ($data!==null) {
      $headers[]='Content-Type: '.($json?'application/json':'application/x-www-form-urlencoded');
      $options['content']=$json?json_encode($data===[]?(object)[]:$data,JSON_THROW_ON_ERROR):http_build_query($data);
    }
    $options['header']=implode("\r\n",$headers)."\r\n";
    $ctx=stream_context_create(['http'=>$options,'ssl'=>['verify_peer'=>true,'verify_peer_name'=>true]]);
    $raw=@file_get_contents($url,false,$ctx,0,1048577);
    $status=$http_response_header[0]??'';
    if (!is_string($raw) || strlen($raw)>1048576 || !preg_match('~^HTTP/\S+ 2\d\d~',$status)) return [];
    $value=json_decode($raw,true);
    return is_array($value)?$value:[];
}
function mo_status(PDO $db,string $key): never {
    chat_require_admin($db);
    $token=mo_token($db,$key);
    response(['ok'=>true,'configured'=>mo_secret($db,$key)!=='' && chat_google_id()!=='',
      'connected'=>!empty($token['refresh_token']),'clientId'=>chat_google_id(),'redirectUri'=>MEET_REDIRECT]);
}
function mo_configure(PDO $db,string $key,array $input): never {
    chat_require_admin($db);
    $value=trim((string)($input['clientSecret']??''));
    if (strlen($value)<12 || strlen($value)>256 || preg_match('/\s/',$value) || chat_google_id()==='')
      fail('Informe o segredo do cliente OAuth Web usado no login Google.');
    if (!hash_equals(mo_secret($db,$key),$value)) $db->exec('DELETE FROM meet_oauth_tokens');
    $q=$db->prepare('INSERT INTO meet_oauth_config(id,secret) VALUES(1,?)
       ON CONFLICT(id) DO UPDATE SET secret=excluded.secret');
    $q->execute([mo_seal($value,$key)]);
    response(['ok'=>true]);
}
function mo_redirect(string $result): never {
    header('Cache-Control: no-store');
    header('Location: https://chatgeb.compassrosesystems.com.br/?acesso=equipe&meet='.rawurlencode($result).'#equipe',true,303);
    exit;
}
function mo_connect(PDO $db,string $key): never {
    chat_require_admin($db);
    if (mo_secret($db,$key)==='' || chat_google_id()==='') mo_redirect('configurar');
    $state=bin2hex(random_bytes(32));$verifier=rtrim(strtr(base64_encode(random_bytes(48)),'+/','-_'),'=');
    $challenge=rtrim(strtr(base64_encode(hash('sha256',$verifier,true)),'+/','-_'),'=');
    $_SESSION['meet_oauth_state']=['state'=>$state,'verifier'=>$verifier,'at'=>time(),'admin'=>(string)$_SESSION['user_id']];
    $params=http_build_query(['client_id'=>chat_google_id(),'redirect_uri'=>MEET_REDIRECT,'response_type'=>'code',
      'scope'=>'openid email https://www.googleapis.com/auth/meetings.space.created',
      'access_type'=>'offline','prompt'=>'consent select_account','state'=>$state,
      'code_challenge'=>$challenge,'code_challenge_method'=>'S256']);
    header('Location: https://accounts.google.com/o/oauth2/v2/auth?'.$params,true,302);exit;
}
function mo_callback(PDO $db,string $key): never {
    if (!chat_is_admin(session_user($db))) mo_redirect('erro');
    $saved=$_SESSION['meet_oauth_state']??[];unset($_SESSION['meet_oauth_state']);
    $state=(string)($_GET['state']??'');$code=(string)($_GET['code']??'');
    if (!$saved || !$state || !hash_equals((string)$saved['state'],$state) ||
        time()-(int)$saved['at']>600 || (string)$saved['admin']!==(string)$_SESSION['user_id'] || !$code)
      mo_redirect('erro');
    try {
      $tokens=mo_http('https://oauth2.googleapis.com/token',['code'=>$code,'client_id'=>chat_google_id(),
        'client_secret'=>mo_secret($db,$key),'redirect_uri'=>MEET_REDIRECT,'grant_type'=>'authorization_code',
        'code_verifier'=>$saved['verifier']]);
      if (empty($tokens['access_token'])) mo_redirect('erro');
      $profile=mo_http('https://openidconnect.googleapis.com/v1/userinfo',null,(string)$tokens['access_token']);
      $account=session_user($db);
      if (empty($profile['email_verified']) || strtolower((string)($profile['email']??''))!==strtolower((string)($account['email']??'')))
        mo_redirect('conta');
      $old=mo_token($db,$key);
      $refresh=(string)($tokens['refresh_token']??($old['refresh_token']??''));
      if ($refresh==='') mo_redirect('erro');
      mo_save_token($db,$key,['access_token'=>$tokens['access_token'],'refresh_token'=>$refresh,
        'expires_at'=>time()+max(0,(int)($tokens['expires_in']??0))]);
      mo_redirect('conectado');
    } catch (Throwable $e) { mo_redirect('erro'); }
}
function mo_create(PDO $db,string $key): string {
    chat_require_admin($db);
    $secret=mo_secret($db,$key);$token=mo_token($db,$key);
    if ($secret==='' || empty($token['refresh_token'])) fail('Conecte sua conta Google nas configurações do Meet.',409);
    if (empty($token['access_token']) || (int)($token['expires_at']??0)<time()+60) {
      $fresh=mo_http('https://oauth2.googleapis.com/token',['client_id'=>chat_google_id(),'client_secret'=>$secret,
        'refresh_token'=>$token['refresh_token'],'grant_type'=>'refresh_token']);
      if (empty($fresh['access_token'])) fail('A conexão Google expirou. Reconecte sua conta.',409);
      $token['access_token']=$fresh['access_token'];$token['expires_at']=time()+max(0,(int)($fresh['expires_in']??0));
      mo_save_token($db,$key,$token);
    }
    $space=mo_http('https://meet.googleapis.com/v2/spaces',[],(string)$token['access_token'],true);
    $url=geb_meet_valid_link($space['meetingUri']??'');
    if ($url==='') fail('O Google não criou a reunião. Verifique a conexão e a API Meet no Google Cloud.',502);
    return $url;
}
