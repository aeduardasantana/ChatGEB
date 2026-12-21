<?php
declare(strict_types=1);
/**
 * ChatGEB — solicitações de videochamadas Google Meet.
 * Um convite por conversa de canal; somente a equipe aprova e compartilha a URL.
 * Não cria links falsos e não grava conversas de vídeo.
 */
function geb_meet_setup(PDO $db): void {
  $db->exec('CREATE TABLE IF NOT EXISTS chat_meet_requests (
    thread_id TEXT PRIMARY KEY REFERENCES chat_threads(id) ON DELETE CASCADE,
    status TEXT NOT NULL, meet_url TEXT NOT NULL DEFAULT "",
    requested_at INTEGER NOT NULL, responded_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
  )');
  $db->exec('CREATE INDEX IF NOT EXISTS idx_chat_meet_requests_status ON chat_meet_requests(status,updated_at)');
}
function geb_meet_row(PDO $db,string $thread): ?array {
  $q=$db->prepare('SELECT status,meet_url,requested_at,responded_at,updated_at
                   FROM chat_meet_requests WHERE thread_id=?');
  $q->execute([$thread]);
  $row=$q->fetch(PDO::FETCH_ASSOC);
  return $row ?: null;
}
function geb_meet_public(?array $row): array {
  if (!$row) return ['status'=>'none','url'=>'','requestedAt'=>0,'updatedAt'=>0];
  $status=(string)$row['status'];
  return [
    'status'=>$status,
    'url'=>$status==='accepted'?(string)$row['meet_url']:'',
    'requestedAt'=>(int)$row['requested_at'],
    'updatedAt'=>(int)$row['updated_at']
  ];
}
function geb_meet_status(PDO $db,array $input): never {
  $channel=chat_channel($input['channel']??'');
  $thread=chat_thread($db,false,$channel);
  response(['ok'=>true,'channel'=>$channel,
    'meet'=>geb_meet_public($thread?geb_meet_row($db,$thread):null)]);
}
function geb_meet_request(PDO $db,array $input,string $privateDir): never {
  $channel=chat_channel($input['channel']??'',false);
  $thread=chat_thread($db,true,$channel);
  $old=geb_meet_row($db,$thread);
  $now=time();
  if ($old && (string)$old['status']==='requested') {
    response(['ok'=>true,'meet'=>geb_meet_public($old),'info'=>'Solicitação já enviada.']);
  }
  // Uma nova solicitação por minuto, mesmo após recusa ou cancelamento.
  if ($old && $now-(int)$old['updated_at']<60) {
    fail('Aguarde um minuto antes de solicitar novamente.',429);
  }
  $q=$db->prepare('INSERT INTO chat_meet_requests(thread_id,status,meet_url,requested_at,responded_at,updated_at)
      VALUES(?,"requested","",?,0,?)
      ON CONFLICT(thread_id) DO UPDATE SET status="requested",meet_url="",requested_at=excluded.requested_at,
      responded_at=0,updated_at=excluded.updated_at');
  $q->execute([$thread,$now,$now]);
  // Marca atividade na caixa da equipe, mesmo se a conversa ainda não tiver mensagens.
  $db->prepare('UPDATE chat_threads SET updated_at=? WHERE id=?')->execute([$now,$thread]);
  geb_push_notify($db,$privateDir,'admin');
  response(['ok'=>true,'meet'=>geb_meet_public(geb_meet_row($db,$thread))]);
}
function geb_meet_cancel(PDO $db,array $input,string $privateDir): never {
  $channel=chat_channel($input['channel']??'');
  $thread=chat_thread($db,false,$channel);
  if (!$thread) fail('Solicitação não encontrada.',404);
  $old=geb_meet_row($db,$thread);
  if (!$old || $old['status']!=='requested') fail('Não há solicitação pendente para cancelar.',409);
  $now=time();
  $db->prepare('UPDATE chat_meet_requests SET status="cancelled",meet_url="",updated_at=? WHERE thread_id=?')
      ->execute([$now,$thread]);
  geb_push_notify($db,$privateDir,'admin');
  response(['ok'=>true,'meet'=>geb_meet_public(geb_meet_row($db,$thread))]);
}
function geb_meet_admin_status(PDO $db,array $input): never {
  chat_require_admin($db);
  $thread=(string)($input['thread']??'');
  if (!preg_match('/^[a-f0-9]{32}$/D',$thread)) fail('Conversa inválida.');
  $q=$db->prepare('SELECT 1 FROM chat_threads WHERE id=?');$q->execute([$thread]);
  if (!$q->fetchColumn()) fail('Conversa não encontrada.',404);
  response(['ok'=>true,'meet'=>geb_meet_public(geb_meet_row($db,$thread))]);
}
function geb_meet_valid_link($raw): string {
  $url=trim((string)$raw);
  if(strlen($url)>200)return '';
  $parts=parse_url($url);
  if (!is_array($parts) ||
      ($parts['scheme']??'')!=='https' ||
      strtolower((string)($parts['host']??''))!=='meet.google.com' ||
      isset($parts['port'])||isset($parts['user'])||isset($parts['pass'])||
      isset($parts['query'])||isset($parts['fragment']))return '';
  $path=(string)($parts['path']??'');
  if (!preg_match('~^/([a-z]{3}-[a-z]{4}-[a-z]{3})/?$~D',$path,$m))return '';
  return 'https://meet.google.com/'.$m[1];
}
function geb_meet_admin_reply(PDO $db,array $input,string $privateDir,string $key): never {
  chat_require_admin($db);
  $thread=(string)($input['thread']??'');
  $decision=(string)($input['decision']??'');
  if(!preg_match('/^[a-f0-9]{32}$/D',$thread)||
     !in_array($decision,['accept','decline','invite'],true))fail('Resposta de videochamada inválida.');
  $q=$db->prepare('SELECT owner_type,owner_key FROM chat_threads WHERE id=?');
  $q->execute([$thread]);
  $owner=$q->fetch(PDO::FETCH_ASSOC);
  if(!$owner)fail('Conversa não encontrada.',404);
  $request=geb_meet_row($db,$thread);
  if($decision!=='invite' && (!$request || $request['status']!=='requested'))fail('Esta solicitação não está aguardando aprovação.',409);
  if ($decision==='invite' && $request && $request['status']==='accepted')
    response(['ok'=>true,'meet'=>geb_meet_public($request)]);
  $url='';
  if ($decision==='accept' || $decision==='invite') {
    $url=($request && $request['status']==='accepted')?geb_meet_valid_link($request['meet_url']??''):'';
    if ($url==='') $url=mo_create($db,$key);
  }
  $status=$decision==='decline'?'declined':'accepted';
  $now=time();
  if ($decision==='invite') {
    $q=$db->prepare('INSERT INTO chat_meet_requests(thread_id,status,meet_url,requested_at,responded_at,updated_at)
      VALUES(?,?,?,?,?,?) ON CONFLICT(thread_id) DO UPDATE SET status=excluded.status,meet_url=excluded.meet_url,
      requested_at=excluded.requested_at,responded_at=excluded.responded_at,updated_at=excluded.updated_at');
    $q->execute([$thread,$status,$url,$now,$now,$now]);
  } else {
    $q=$db->prepare('UPDATE chat_meet_requests SET status=?,meet_url=?,responded_at=?,updated_at=?
                     WHERE thread_id=? AND status="requested"');
    $q->execute([$status,$url,$now,$now,$thread]);
    if($q->rowCount()!==1)fail('A solicitação já foi respondida.',409);
  }
  $db->prepare('UPDATE chat_threads SET updated_at=? WHERE id=?')->execute([$now,$thread]);
  if ($url!=='') {
    $db->prepare('INSERT INTO chat_messages(id,thread_id,sender,body,created_at) VALUES(?,?,"operator",?,?)')
       ->execute([bin2hex(random_bytes(16)),$thread,'Convite para videochamada: '.$url,$now]);
  }
  geb_push_notify($db,$privateDir,'chat',(string)$owner['owner_type'],(string)$owner['owner_key']);
  response(['ok'=>true,'meet'=>geb_meet_public(geb_meet_row($db,$thread))]);
}
