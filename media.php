<?php
declare(strict_types=1);
function media_setup(PDO $db): void {
    $db->exec('CREATE TABLE IF NOT EXISTS chat_attachments (
      id TEXT PRIMARY KEY, message_id TEXT NOT NULL UNIQUE REFERENCES chat_messages(id) ON DELETE CASCADE,
      name TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, credit TEXT NOT NULL DEFAULT ""
    )');
}
function media_attach(PDO $db,string $message,array $a): void {
    $db->prepare('INSERT INTO chat_attachments(id,message_id,name,mime,size,credit) VALUES(?,?,?,?,?,?)')
       ->execute([$a['id'],$message,$a['name'],$a['mime'],$a['size'],$a['credit']]);
}
function media_directory(string $dir): string {
    $path=$dir.'/attachments';
    if (!is_dir($path) && !mkdir($path,0700,true) && !is_dir($path)) fail('Armazenamento indisponível.',503);
    return $path;
}
function media_upload(PDO $db,string $dir,string $key): never {
    if ((int)($_SERVER['CONTENT_LENGTH']??0)>8500000) fail('O arquivo deve ter até 8 MB.',413);
    $f=$_FILES['file']??null;
    if (!$f || !is_array($f) || ($f['error']??UPLOAD_ERR_NO_FILE)!==UPLOAD_ERR_OK ||
        !is_uploaded_file((string)$f['tmp_name'])) fail('Não foi possível receber o arquivo. Verifique o limite de envio do servidor.',400);
    $size=(int)$f['size'];
    if ($size<1 || $size>8388608) fail('O arquivo deve ter até 8 MB.',413);
    $name=basename(str_replace('\\','/',(string)$f['name']));
    $name=preg_replace('/[\x00-\x1F\x7F]/u','',$name)??'';
    if ($name==='' || strlen($name)>180) fail('Nome de arquivo inválido.');
    $ext=strtolower(pathinfo($name,PATHINFO_EXTENSION));
    $tmp=(string)$f['tmp_name'];
    if (!class_exists('finfo')) fail('Validação de arquivos indisponível.',503);
    $detected=(new finfo(FILEINFO_MIME_TYPE))->file($tmp);
    $types=[
      'jpg'=>['image/jpeg'],'jpeg'=>['image/jpeg'],'png'=>['image/png'],
      'gif'=>['image/gif'],'webp'=>['image/webp'],'pdf'=>['application/pdf'],
      'txt'=>['text/plain'],'docx'=>['application/zip','application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
      'xlsx'=>['application/zip','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
      'webm'=>['audio/webm','video/webm'],'ogg'=>['audio/ogg','application/ogg','video/ogg'],
      'm4a'=>['audio/mp4','video/mp4','audio/x-m4a'],'mp3'=>['audio/mpeg','audio/mp3'],
      'wav'=>['audio/wav','audio/x-wav','audio/vnd.wave']
    ];
    if (!isset($types[$ext]) || !in_array($detected,$types[$ext],true)) fail('Formato de arquivo não permitido.',415);
    if (str_starts_with((string)$detected,'image/')) {
      $dim=@getimagesize($tmp);
      if (!$dim || $dim[0]*$dim[1]>25000000 || $dim['mime']!==$detected) fail('Imagem inválida ou muito grande.');
    }
    if ($ext==='txt' && !preg_match('//u',(string)file_get_contents($tmp))) fail('Envie texto em UTF-8.');
    if (in_array($ext,['docx','xlsx'],true)) {
      if (!class_exists('ZipArchive')) fail('Documentos Office indisponíveis neste servidor.',503);
      $zip=new ZipArchive();
      if ($zip->open($tmp)!==true) fail('Documento inválido.');
      $entry=$ext==='docx'?'word/document.xml':'xl/workbook.xml';
      $valid=$zip->locateName('[Content_Types].xml')!==false && $zip->locateName($entry)!==false;
      $zip->close();
      if (!$valid) fail('Documento inválido.');
    }
    $role=(string)($_POST['role']??'chat');
    $thread=(string)($_POST['thread']??'');
    $owner=null;
    if ($role==='admin') {
      chat_require_admin($db);
      if (!preg_match('/^[a-f0-9]{32}$/D',$thread)) fail('Selecione uma conversa.');
      $q=$db->prepare('SELECT owner_type,owner_key FROM chat_threads WHERE id=?');$q->execute([$thread]);
      $owner=$q->fetch();
      if (!$owner) fail('Conversa não encontrada.',404);
      // Limite de anexos enviados pela equipe por minuto.
      $q=$db->prepare('SELECT count(*) FROM chat_messages WHERE thread_id=? AND sender="operator" AND created_at>?');
      $q->execute([$thread,time()-60]);
      if ((int)$q->fetchColumn()>=30) fail('Aguarde antes de enviar outro arquivo.',429);
    } elseif ($role!=='chat') fail('Acesso inválido.',403);
    $credit=trim((string)($_POST['credit']??''));
    if (strlen($credit)>1000) fail('Crédito muito longo.');
    $mime=match($ext) {'webm'=>'audio/webm','ogg'=>'audio/ogg','m4a'=>'audio/mp4',default=>(string)$detected};
    $a=['id'=>bin2hex(random_bytes(16)),'name'=>$name,'mime'=>$mime,'size'=>$size,'credit'=>$credit];
    $path=media_directory($dir).'/'.$a['id'];
    if (!move_uploaded_file($tmp,$path)) fail('Falha ao armazenar o arquivo.',503);
    @chmod($path,0600);
    register_shutdown_function(static function() use ($db,$path,$a) {
      try {$q=$db->prepare('SELECT 1 FROM chat_attachments WHERE id=?');$q->execute([$a['id']]);if (!$q->fetchColumn()) @unlink($path);}
      catch(Throwable $e) { /* Preservar em caso de dúvida sobre a transação. */ }
    });
    $body='Anexo: '.$name;
    if ($role==='chat') chat_send($db,$key,['channel'=>$_POST['channel']??'','message'=>$body],$dir,$a);
    $db->beginTransaction();
    try {
      $id=bin2hex(random_bytes(16));
      $db->prepare('INSERT INTO chat_messages(id,thread_id,sender,body,created_at) VALUES(?,?,"operator",?,?)')->execute([$id,$thread,$body,time()]);
      media_attach($db,$id,$a);
      $db->prepare('UPDATE chat_threads SET updated_at=? WHERE id=?')->execute([time(),$thread]);
      $db->commit();
    } catch(Throwable $e) {if ($db->inTransaction()) $db->rollBack();throw $e;}
    geb_push_notify($db,$dir,'chat',(string)$owner['owner_type'],(string)$owner['owner_key']);
    response(['ok'=>true,'messages'=>chat_messages($db,$thread)]);
}
function media_download(PDO $db,string $dir,string $id): never {
    if (!preg_match('/^[a-f0-9]{32}$/D',$id)) fail('Arquivo inválido.',404);
    $q=$db->prepare('SELECT a.*,t.owner_type,t.owner_key FROM chat_attachments a
      JOIN chat_messages m ON m.id=a.message_id JOIN chat_threads t ON t.id=m.thread_id WHERE a.id=?');
    $q->execute([$id]);$a=$q->fetch();
    if (!$a) fail('Arquivo não encontrado.',404);
    [$type,$owner]=chat_owner($db);
    if (!chat_is_admin(session_user($db)) && ($type!==$a['owner_type'] || !hash_equals((string)$a['owner_key'],$owner)))
      fail('Acesso não autorizado.',403);
    $path=media_directory($dir).'/'.$id;
    if (!is_file($path)) fail('Arquivo não encontrado.',404);
    $inline=str_starts_with($a['mime'],'image/') || str_starts_with($a['mime'],'audio/');
    header('Content-Type: '.$a['mime']);
    header('Content-Disposition: '.($inline?'inline':'attachment')."; filename*=UTF-8''".rawurlencode($a['name']));
    header('Content-Length: '.filesize($path));
    header('Cache-Control: private, no-store');
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: default-src 'none'; sandbox");
    readfile($path);exit;
}
