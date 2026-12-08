#!/usr/bin/env python3
"""Local privileged adapter. Only a Unix socket, fixed operations, no shell input."""
import base64
import fcntl
import hashlib
import hmac
import http.client
import importlib.machinery
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import socketserver
import sqlite3
import subprocess
import threading
import time
import urllib.parse
import urllib.request
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import hostexec

HUI_DB = Path('/var/lib/h-ui/data/h_ui.db')
EXITS = Path('/etc/hysteria/exits.json')
FEED = Path('/opt/rtrust-updates')
PACKAGES = Path('/opt/vpn-console/packages')
BACKUPS = Path('/root/hysteria-route-backups')
HYSTERIA_LOCK = Path('/run/hysteria-exit-switch.lock')
TG = Path('/etc/vpn-telegram/config.json')
ROOT_KEY = Path('/opt/vpn-console/root.pub')
SOCKET = '/run/vpn-console/agent.sock'
LOCK = threading.Lock()
ORIGIN = os.environ.get('CONSOLE_PUBLIC_ORIGIN', 'https://onixus-rf.duckdns.org').rstrip('/')
# 90s is inside the 4s–120s validator; 120s is the boundary some builds reject.
QUIC_IDLE = '90s'
QUIC_KEEPALIVE = '4s'
UDP_IDLE = '120s'

class Rejected(Exception):
    pass

def run(args, timeout=30):
    return hostexec.run(args, timeout, error=Rejected)

def read_db(sql, args=()):
    c=sqlite3.connect(f'file:{HUI_DB}?mode=ro', uri=True)
    try:
        c.row_factory=sqlite3.Row
        return [dict(r) for r in c.execute(sql,args)]
    finally: c.close()

def hui_config():
    return yaml.safe_load(read_db('SELECT value FROM config WHERE key=?', ('HYSTERIA2_CONFIG',))[0]['value'])

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

def hui(method, path, payload=None):
    admin = read_db("SELECT id,username FROM account WHERE role='admin' AND deleted=0 LIMIT 1")[0]
    key = read_db('SELECT value FROM config WHERE key=?', ('JWT_SECRET',))[0]['value']
    claims = {'account': dict(admin, roles=['admin'], deleted=0), 'iss':'h-ui', 'exp': int(time.time())+60}
    token = b64(b'{"alg":"HS256","typ":"JWT"}')+'.'+b64(json.dumps(claims).encode())
    token += '.'+b64(hmac.new(key.encode(), token.encode(), hashlib.sha256).digest())
    context = read_db('SELECT value FROM config WHERE key=?', ('H_UI_WEB_CONTEXT',))[0]['value'].rstrip('/')
    if context and not re.fullmatch(r'/[a-zA-Z0-9/_-]*', context):
        raise Rejected('Некорректный путь H UI')
    con = http.client.HTTPConnection('127.0.0.1',8081,timeout=15)
    try:
        con.request(method, context+'/hui/'+path, body=json.dumps(payload).encode() if payload is not None else None,
                    headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        r=con.getresponse(); result=json.loads(r.read(2*1024*1024))
        if r.status != 200 or result.get('code') != 20000:
            raise Rejected('H UI отклонил операцию')
        return result.get('data')
    finally:
        con.close()

def hysteria_core_snapshot():
    config=hui_config(); listen=str(config.get('listen') or '')
    port=listen.rsplit(':',1)[-1]
    hop=read_db('SELECT value FROM config WHERE key=?', ('HYSTERIA2_CONFIG_PORT_HOPPING',))
    return {'port':int(port) if port.isdigit() else None,
            'obfs':config.get('obfs',{}).get('type')=='salamander',
            'hop':(hop[0]['value'] if hop else '') or ''}

def ensure_hysteria_hold(config):
    """Pin QUIC idle and UDP idle. Other quic keys and the rest of the config stay."""
    if not isinstance(config, dict): raise Rejected('Конфигурация Hysteria повреждена')
    quic=config.get('quic')
    if not isinstance(quic, dict):
        quic={}; config['quic']=quic
    quic['maxIdleTimeout']=QUIC_IDLE
    config['udpIdleTimeout']=UDP_IDLE
    return config

def hysteria_hold_needed(config):
    if not isinstance(config, dict): return True
    quic=config.get('quic')
    idle=quic.get('maxIdleTimeout') if isinstance(quic, dict) else None
    return idle!=QUIC_IDLE or config.get('udpIdleTimeout')!=UDP_IDLE

def reconcile_hysteria_hold():
    """Best-effort pin on agent start. Never raises and never logs secrets."""
    try:
        if not HUI_DB.is_file(): return
        try: config=hui_config()
        except Exception: return
        if not hysteria_hold_needed(config): return
        try: switch=module_switch()
        except Exception: return
        try: lock_file=HYSTERIA_LOCK.open('a')
        except Exception: return
        with lock_file:
            try: fcntl.flock(lock_file, fcntl.LOCK_EX)
            except Exception: return
            try:
                old=switch.get_config(); current=yaml.safe_load(old)
            except Exception: return
            if not hysteria_hold_needed(current) or not isinstance(current, dict): return
            ensure_hysteria_hold(current)
            updated=yaml.safe_dump(current, sort_keys=False)
            if yaml.safe_load(updated)!=current: return
            try:
                BACKUPS.mkdir(mode=0o700, exist_ok=True)
                backup=BACKUPS/(time.strftime('%Y%m%d-%H%M%S')+'-hysteria-hold-'+secrets.token_hex(4)+'.yaml')
                backup.write_text(old); backup.chmod(0o600)
            except Exception: return
            active=False
            try: active=run(['systemctl','is-active','h-ui'])=='active'
            except Exception: active=False
            written=False
            try:
                switch.write_config(updated); written=True
                if active:
                    run(['systemctl','restart','h-ui'])
                    if run(['systemctl','is-active','h-ui'])!='active':
                        raise Rejected('Hysteria не запустилась')
            except Exception:
                if written:
                    try: switch.write_config(old)
                    except Exception: pass
                    if active:
                        try: run(['systemctl','start','h-ui'])
                        except Exception: pass
    except Exception:
        return

def apply_hysteria_core(data):
    """Change listen port and salamander masking. The current password is never returned."""
    port=data.get('port'); enabled=data.get('obfs'); password=data.get('obfs_password','')
    if type(port) is not int or not (port==443 or 1024<=port<=65535): raise Rejected('Порт Hysteria: 443 или 1024–65535')
    if type(enabled) is not bool or not isinstance(password,str): raise Rejected('Некорректные параметры Hysteria')
    if password and not re.fullmatch(r'[A-Za-z0-9._~+/-]{8,64}',password): raise Rejected('Пароль маскировки: 8–64 символа без пробелов')
    switch=module_switch(); old=switch.get_config(); config=yaml.safe_load(old)
    if not isinstance(config,dict): raise Rejected('Конфигурация Hysteria повреждена')
    current=((config.get('obfs') or {}).get('salamander') or {}).get('password')
    listen=str(config.get('listen') or ':443')
    previous=listen.rsplit(':',1)[-1] if ':' in listen else ''
    host=listen.rsplit(':',1)[0] if ':' in listen else ''
    config['listen']=host+':'+str(port)
    if enabled:
        if password: config['obfs']={'type':'salamander','salamander':{'password':password}}
        elif not current: raise Rejected('Для включения маскировки нужен пароль')
    else: config.pop('obfs',None)
    ensure_hysteria_hold(config)
    updated=yaml.safe_dump(config,sort_keys=False)
    if yaml.safe_load(updated)!=config: raise Rejected('Конфигурация Hysteria не сохраняется без искажений')
    changed=previous!=str(port) or bool(password) or (not enabled and bool(current))
    BACKUPS.mkdir(mode=0o700,exist_ok=True)
    backup=BACKUPS/(time.strftime('%Y%m%d-%H%M%S')+'-hysteria-core-'+secrets.token_hex(4)+'.yaml')
    backup.write_text(old); backup.chmod(0o600)
    # Same lock as exit switching: both rewrite HYSTERIA2_CONFIG and restart h-ui.
    with HYSTERIA_LOCK.open('a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise Rejected('Выход Hysteria уже переключается. Повторите после завершения.')
        run(['systemctl','stop','h-ui'])
        written=False
        try:
            if switch.get_config()!=old: raise Rejected('Конфигурация изменилась во время применения')
            switch.write_config(updated); written=True
            run(['systemctl','start','h-ui'])
            if run(['systemctl','is-active','h-ui'])!='active': raise Rejected('Hysteria не запустилась')
        except BaseException as error:
            if not written:
                run(['systemctl','start','h-ui'])
                raise
            try:
                switch.write_config(old); run(['systemctl','start','h-ui'])
            except Exception: raise Rejected('Hysteria не запустилась. Конфигурация сохранена в '+backup.name+'; восстановите её вручную.') from error
            raise
    message='Настройки Hysteria применены. Выпустите конфигурации заново: порт или маскировка изменились.' if changed else 'Настройки Hysteria применены. Клиенты кратко переподключатся.'
    return {'message':message,'port':port,'obfs':enabled,'reexport':changed}

def hysteria_share(account):
    """R-TrustTunnel reads a port set in the address; YAML carries hopInterval.

    YAML несёт QUIC idle/keepalive, URI их не передаёт; клиенту по одной ссылке нужен повторный импорт YAML либо клиент со своим keepalive.
    """
    host=urllib.parse.urlsplit(ORIGIN).hostname
    config=hui_config()
    rows=read_db('SELECT value FROM config WHERE key=?', ('HYSTERIA2_CONFIG_PORT_HOPPING',))
    hop=(rows[0]['value'] if rows else '').strip()
    if hop and not re.fullmatch(r'\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*', hop):
        raise Rejected('Некорректный диапазон порт-хопинга')
    listen=str(config.get('listen') or ':443')
    listen_port=listen.rsplit(':',1)[-1] if ':' in listen else '443'
    if not listen_port.isdigit() or not 1<=int(listen_port)<=65535: raise Rejected('Некорректный порт Hysteria')
    parts=[item.strip() for item in hop.split(',') if item.strip() and item.strip()!=listen_port]
    ports=listen_port+((','+','.join(parts)) if parts else '')
    query={'sni':host}
    obfs=''
    if config.get('obfs',{}).get('type')=='salamander':
        obfs=config['obfs']['salamander']['password']
        query.update(obfs='salamander',**{'obfs-password':obfs})
    link=('hysteria2://'+urllib.parse.quote(account['con_pass'],safe='')
          +'@'+host+':'+ports+'/?'+urllib.parse.urlencode(query)
          +'#'+urllib.parse.quote(account['username']))
    lines=['server: '+host+':'+ports,'auth: '+account['con_pass'],'tls:','  sni: '+host]
    if obfs:
        lines+=['obfs:','  type: salamander','  salamander:','    password: '+obfs]
    lines+=['quic:','  maxIdleTimeout: '+QUIC_IDLE,'  keepAlivePeriod: '+QUIC_KEEPALIVE,'udpIdleTimeout: '+UDP_IDLE]
    if parts:
        lines+=['transport:','  udp:','    hopInterval: 15s']
    return {'content':link,'yaml':'\n'.join(lines)+'\n'}

def account(id):
    rows=read_db("SELECT * FROM account WHERE id=? AND role='user'", (int(id),))
    if not rows: raise Rejected('Пользователь Hysteria не найден')
    return rows[0]

def route_snapshot():
    c=hui_config(); profiles=json.loads(EXITS.read_text()); rules=c.get('acl',{}).get('inline',[])
    names={p['outbound']['name']:k for k,p in profiles.items()}
    return {'selected':names.get(rules[-1].split('(')[0],'custom') if rules else 'custom',
            'rules':rules,'revision':hashlib.sha256(json.dumps(c,sort_keys=True).encode()).hexdigest(),
            'exits':[{'id':k,'name':p['outbound']['name'],'host':p.get('expected_host',p.get('expected_ip','')),
                      'via':p['outbound']['socks5']['addr']} for k,p in profiles.items()],
            'trusttunnel':'direct','host':'direct'}

def module_switch():
    loader=importlib.machinery.SourceFileLoader('route_switch','/usr/local/sbin/hysteria-exit-switch')
    spec=importlib.util.spec_from_loader(loader.name,loader); mod=importlib.util.module_from_spec(spec); loader.exec_module(mod)
    return mod

# Exception targets. `clean` is an optional exit for anti-bot sensitive sites (docs/antibot.md);
# it is never offered as the catch-all.
RULE_TARGETS = ('local','primary','reserve','clean','reject')

def validate_rules(items):
    if not isinstance(items,list) or len(items)>128: raise Rejected('Не более 128 правил')
    rules=[]
    for item in items:
        if set(item) != {'target','kind','value'}: raise Rejected('Некорректное правило')
        target,kind,value=item['target'],item['kind'],item['value']
        if target not in RULE_TARGETS: raise Rejected('Неизвестный выход')
        if not isinstance(value,str): raise Rejected('Некорректное значение')
        if kind=='suffix':
            value=value.encode('idna').decode('ascii').lower()
            if len(value)>253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',v) for v in value.split('.')):
                raise Rejected('Некорректный домен')
            match='suffix:'+value
        elif kind=='cidr':
            try: match=str(ipaddress.ip_network(value,strict=True))
            except ValueError: raise Rejected('Некорректная подсеть')
        elif kind=='geoip' and value in ('ru','by','kz','kg','tj','uz','am','az','md','tm'):
            match='geoip:'+value
        else: raise Rejected('Неизвестный тип правила')
        rules.append((target,match))
    return rules

def apply_routes(data):
    target=data.get('exit'); rules=validate_rules(data.get('rules',[]))
    if target not in ('primary','reserve'): raise Rejected('Неизвестный выход')
    # Same lock as the existing Telegram/CLI route switch.
    with open(HYSTERIA_LOCK,'w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        snap=route_snapshot()
        if data.get('revision')!=snap['revision']: raise Rejected('Маршруты изменились. Обновите страницу.')
        m=module_switch(); profiles=json.loads(EXITS.read_text())
        for p in profiles.values():
            if p.get('expected_host'): p['expected_ip']=socket.gethostbyname(p['expected_host'])
        missing={t for t,_ in rules if t not in ('local','reject') and t not in profiles}
        if missing: raise Rejected('Выход не настроен: '+', '.join(sorted(missing)))
        used={target}|{t for t,_ in rules if t in profiles}
        for t in used: m.check_exit(profiles[t])
        old=m.get_config(); c=yaml.safe_load(old)
        original=c['acl']['inline']
        # Never let the UI remove panel access or private-network rejection.
        prefix=['local(10.254.77.1, tcp/18082, 127.0.0.1)','local(10.254.77.1, tcp/8081, 127.0.0.1)','reject(geoip:private)']
        if original[:3]!=prefix: raise Rejected('Защищённые правила изменились; требуется проверка оператора')
        names={k:p['outbound']['name'] for k,p in profiles.items()}
        protected=[r for r in original[3:] if r in ('local(all, udp/53, 127.0.0.1)','local(all, tcp/53, 127.0.0.1)')]
        c['acl']['inline']=prefix+protected+[f'{names.get(t,t)}({v})' for t,v in rules]+[names[target]+'(all)']
        BACKUPS.mkdir(mode=0o700,exist_ok=True)
        backup=BACKUPS/(time.strftime('%Y%m%d-%H%M%S')+'-console-'+secrets.token_hex(4)+'.yaml')
        backup.write_text(old); backup.chmod(0o600)
        watchdog='vpn-console-rollback-'+secrets.token_hex(4)
        run(['systemd-run','--quiet','--unit='+watchdog,'--on-active=180s','/usr/local/sbin/hysteria-exit-switch','_restore',str(backup)])
        try:
            run(['systemctl','stop','h-ui'])
            if m.get_config()!=old:
                backup.write_text(m.get_config())
                raise Rejected('Конфигурация изменилась во время применения')
            m.write_config(yaml.safe_dump(c,sort_keys=False)); run(['systemctl','start','h-ui'])
            ip=m.probe_hysteria(profiles[target]['expected_ip'])
        except BaseException:
            m.restore(backup); run(['systemctl','stop',watchdog+'.timer']); raise
        run(['systemctl','stop',watchdog+'.timer'])
        return {'message':'Маршруты применены; Hysteria egress '+ip,'backup':backup.name}

def verify_manifest(path, artifact=False, fresh=True):
    if path.stat().st_size>16384: raise Rejected('Слишком большой манифест')
    raw=path.read_bytes(); env=json.loads(raw)
    payload=base64.b64decode(env['payload'],validate=True)
    Ed25519PublicKey.from_public_bytes(ROOT_KEY.read_bytes()).verify(base64.b64decode(env['signature'],validate=True),payload)
    m=json.loads(payload); now=int(time.time())
    if m['schema']!=1 or m['target']!='windows-x86_64' or not m['min_ipc']<=1<=m['max_ipc']:
        raise Rejected('Несовместимый релиз')
    if fresh and not (m['published']<=now+300 and now<m['expires']<=m['published']+31*86400): raise Rejected('Манифест истёк')
    url=urllib.parse.urlsplit(m['url'])
    expected=f"/rtrust/releases/{m['sequence']}/{m['target']}/setup.exe"
    if url.scheme!='https' or url.netloc!='onixus-rf.duckdns.org' or url.path!=expected or url.query or url.fragment:
        raise Rejected('Неверный адрес артефакта')
    pkg=FEED/str(m['sequence'])/m['target']/'setup.exe'
    if not pkg.is_file() or not 0<m['size']<=256*1024*1024 or pkg.stat().st_size!=m['size']: raise Rejected('Артефакт отсутствует или повреждён')
    if artifact:
        with pkg.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
        if not hmac.compare_digest(digest,m['sha256']): raise Rejected('Хеш артефакта не совпадает')
    return m,raw

def updates():
    result=[]
    active=FEED/'windows-x86_64'/'latest.json'
    active_seq=active_expires=None
    try: payload=json.loads(base64.b64decode(json.loads(active.read_bytes())['payload'])); active_seq,active_expires=payload['sequence'],payload['expires']
    except (OSError,ValueError,KeyError): pass
    for p in sorted(FEED.glob('[0-9]*/windows-x86_64/manifest.json')):
        item={'id':p.parent.parent.name,'component':'rtrust','active':False}
        try:
            # Signature first; freshness is reported separately so expiry is visible ahead of time.
            m,_=verify_manifest(p,fresh=False)
            item.update(version=m['version'],sequence=m['sequence'],target=m['target'],expires=m['expires'],active=m['sequence']==active_seq)
            try: verify_manifest(p); item['valid']=True
            except Rejected as e: item.update(valid=False,reason=str(e))
        except Exception: item.update(valid=False,reason='Подпись, срок или артефакт не прошли проверку')
        result.append(item)
    return {'releases':result,'active_sequence':active_seq,'active_expires':active_expires,'server_packages':server_packages()}

def promote(data):
    seq=str(data.get('sequence',''))
    if not re.fullmatch('[1-9][0-9]{0,9}',seq): raise Rejected('Некорректный номер релиза')
    p=FEED/seq/'windows-x86_64'/'manifest.json'; m,raw=verify_manifest(p,True)
    active=FEED/'windows-x86_64'/'latest.json'; current,_=verify_manifest(active,fresh=False)
    if m['sequence']<current['sequence']: raise Rejected('Понижение sequence запрещено')
    if m['sequence']!=int(seq): raise Rejected('Несоответствие каталога релиза')
    backup=PACKAGES/('feed-before-'+str(int(time.time()))+'.bak')
    backup.parent.mkdir(mode=0o700,exist_ok=True); shutil.copy2(active,backup)
    temp=active.with_name('.console-channel-'+secrets.token_hex(6)); temp.write_bytes(raw); temp.chmod(0o644); temp.replace(active)
    return {'message':'Канал Windows переключён на '+m['version']}

def server_packages():
    items=[]
    for p in sorted(PACKAGES.glob('*.json')):
        try:
            m=json.loads(p.read_text())
            if m.get('component') in ('hysteria','trusttunnel'):
                items.append({'id':p.stem,'component':m['component'],'version':str(m.get('version',''))})
        except (ValueError,OSError): continue
    return items

def server_update(data):
    name=data.get('package','')
    if not re.fullmatch('[a-zA-Z0-9_-]{1,80}',name): raise Rejected('Неверный пакет')
    # Operator-staged, root-owned recipes only. No executable uploads or URLs from UI.
    path=PACKAGES/(name+'.json'); st=path.stat()
    if st.st_uid!=0 or st.st_mode&0o022: raise Rejected('Небезопасные права пакета')
    m=json.loads(path.read_text()); component=m.get('component')
    if component=='hysteria':
        binary=PACKAGES/(name+'.bin'); st=binary.stat()
        if binary.is_symlink() or st.st_uid!=0 or st.st_mode&0o022: raise Rejected('Небезопасный бинарник')
        with binary.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
        if digest!=m.get('sha256'): raise Rejected('Хеш пакета не совпадает')
        # H UI uses its own managed binary: require exact operator-discovered path.
        dest=Path('/var/lib/h-ui/bin/hysteria-linux-amd64')
        if not dest.is_file(): raise Rejected('Путь Hysteria требует сверки с текущим H UI')
        old=PACKAGES/(name+'.rollback'); shutil.copy2(dest,old)
        try:
            run(['systemctl','stop','h-ui']); shutil.copy2(binary,dest); dest.chmod(0o755)
            run(['systemctl','start','h-ui']); time.sleep(2)
            snap=route_snapshot(); mod=module_switch(); p=json.loads(EXITS.read_text())[snap['selected']]
            if p.get('expected_host'): p['expected_ip']=socket.gethostbyname(p['expected_host'])
            mod.probe_hysteria(p['expected_ip'])
        except BaseException:
            run(['systemctl','stop','h-ui']); shutil.copy2(old,dest); run(['systemctl','start','h-ui']); raise
    elif component=='trusttunnel':
        probe=Path('/opt/vpn-console/probes/trusttunnel')
        if not probe.is_file() or probe.stat().st_uid!=0 or probe.stat().st_mode&0o022:
            raise Rejected('Не установлен проверенный протокольный probe TrustTunnel')
        image=m.get('image','')
        if not re.fullmatch(r'(?:[a-zA-Z0-9./:_-]+@)?sha256:[0-9a-f]{64}',image): raise Rejected('Нужен образ, закреплённый digest')
        run(['docker','image','inspect',image])  # must already be loaded by the operator
        compose=Path('/opt/trusttunnel-web/compose.yaml'); old=compose.read_text()
        cfg=yaml.safe_load(old); cfg['services']['trusttunnel-web']['image']=image
        backup=PACKAGES/(name+'-'+str(int(time.time()))+'.compose.bak'); backup.write_text(old); backup.chmod(0o600)
        dbpath=Path('/opt/trusttunnel-web/data/trusttunnel-web.db')
        with sqlite3.connect(dbpath) as src, sqlite3.connect(PACKAGES/(name+'-'+str(int(time.time()))+'.db.bak')) as dst: src.backup(dst)
        def up(): run(['docker','compose','-f',str(compose),'up','-d','--no-deps','trusttunnel-web'],90)
        try:
            compose.write_text(yaml.safe_dump(cfg,sort_keys=False)); up()
            for _ in range(20):
                try:
                    run(['docker','exec','trusttunnel-web','python','-c',"import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=3).status==200"])
                    break
                except Rejected: time.sleep(2)
            else: raise Rejected('Проверка новой панели не пройдена')
            # A root-owned protocol probe is mandatory for server upgrades.
            probe=Path('/opt/vpn-console/probes/trusttunnel')
            if not probe.is_file() or probe.stat().st_uid!=0 or probe.stat().st_mode&0o022:
                raise Rejected('Не установлен проверенный протокольный probe TrustTunnel')
            run([str(probe)],60)
        except BaseException:
            compose.write_text(old); up(); raise
    else: raise Rejected('Неизвестный компонент')
    return {'message':'Обновление проверено и применено'}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    # No redirects: the bot token must never leave Telegram.
    def redirect_request(self,*args): return None

def _recvall(sock, size):
    buf = b''
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk: raise OSError('short')
        buf += chunk
    return buf

def telegram_socket(timeout):
    """api.telegram.org is blocked here. Use the primary SOCKS exit."""
    if not EXITS.is_file(): return socket.create_connection(('api.telegram.org', 443), timeout)
    primary = json.loads(EXITS.read_text())['primary']
    if not primary.get('expected_host'):
        raise OSError('primary exit has no expected host')
    creds = primary['outbound']['socks5']
    host, port = creds['addr'].rsplit(':', 1)
    sock = socket.create_connection((host, int(port)), timeout)
    sock.settimeout(timeout)
    sock.sendall(b'\x05\x01\x02')
    if sock.recv(2) != b'\x05\x02': raise OSError('socks')
    user, password = creds['username'].encode(), creds['password'].encode()
    sock.sendall(b'\x01' + bytes([len(user)]) + user + bytes([len(password)]) + password)
    if sock.recv(2) != b'\x01\x00': raise OSError('socks auth')
    dest = b'api.telegram.org'
    sock.sendall(b'\x05\x01\x00\x03' + bytes([len(dest)]) + dest + (443).to_bytes(2, 'big'))
    hdr = _recvall(sock, 4)
    if hdr[1] != 0: raise OSError('socks connect')
    if hdr[3] == 1: _recvall(sock, 6)
    elif hdr[3] == 3:
        n = _recvall(sock, 1)[0]; _recvall(sock, n + 2)
    elif hdr[3] == 4: _recvall(sock, 18)
    else: raise OSError('socks atyp')
    return sock

class TelegramHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        raw = telegram_socket(self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname='api.telegram.org')

class TelegramHandler(urllib.request.HTTPSHandler):
    def https_open(self, req): return self.do_open(TelegramHTTPSConnection, req)

def telegram_opener():
    return urllib.request.build_opener(NoRedirect, TelegramHandler)

def service_active(unit):
    """is-active exits non-zero when the unit is stopped. That is a state, not a failure."""
    try: completed=subprocess.run(['systemctl','is-active',unit],capture_output=True,text=True,timeout=15)
    except Exception: return False
    return completed.returncode==0 and completed.stdout.strip()=='active'

def telegram_snapshot():
    state={'configured':TG.is_file(),'owner':None,'username':None,'running':False}
    if TG.is_file():
        cfg=json.loads(TG.read_text())
        if isinstance(cfg.get('owner'),int) and cfg['owner']>0: state['owner']=cfg['owner']
        if isinstance(cfg.get('username'),str): state['username']=cfg['username'][:64]
    state['running']=service_active('vpn-telegram')
    return state

def configure_telegram(data):
    """Bind the existing owner-only bot. The token is checked, then stored outside the browser."""
    token=data.get('token'); owner=data.get('owner')
    if not isinstance(token,str) or not re.fullmatch(r'[0-9]{6,12}:[A-Za-z0-9_-]{30,64}',token):
        raise Rejected('Некорректный токен бота')
    if type(owner) is not int or not 0<owner<=2**63-1: raise Rejected('Некорректный ID владельца')
    panel=ORIGIN+'/console/'
    if not re.fullmatch(r'https://[A-Za-z0-9.-]+(?::\d+)?/console/',panel):
        raise Rejected('Некорректный адрес панели')
    # getMe only authenticates the token in the path. Never let that URL reach an error string.
    req=urllib.request.Request('https://api.telegram.org/bot'+token+'/getMe',data=b'{}',headers={'Content-Type':'application/json'})
    try:
        with telegram_opener().open(req,timeout=15) as response: result=json.load(response)
    except urllib.error.HTTPError: raise Rejected('Telegram не подтвердил токен')
    except Exception: raise Rejected('Telegram недоступен. Повторите, когда api.telegram.org отвечает.')
    username=(result.get('result') or {}).get('username') if result.get('ok') else None
    if not isinstance(username,str) or not re.fullmatch(r'[A-Za-z0-9_]{4,32}',username):
        raise Rejected('Telegram не подтвердил токен')
    installed=Path('/etc/systemd/system/vpn-telegram.service').is_file() or Path('/usr/lib/systemd/system/vpn-telegram.service').is_file()
    TG.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    previous=TG.read_bytes() if TG.is_file() else None
    temporary=TG.with_name('.config-'+secrets.token_hex(6)+'.json')
    temporary.write_text(json.dumps({'token':token,'owner':owner,'username':username,'panel_url':panel},indent=2)+'\n')
    os.chmod(temporary,0o600); temporary.replace(TG)
    if not installed:
        return {'configured':True,'owner':owner,'username':username,'running':False,'message':'Конфигурация записана. Служба vpn-telegram на этом сервере не установлена'}
    try:
        run(['systemctl','daemon-reload']); run(['systemctl','enable','--now','vpn-telegram']); run(['systemctl','restart','vpn-telegram'])
        if not service_active('vpn-telegram'): raise Rejected('Служба vpn-telegram не запустилась')
    except BaseException as error:
        if previous is None: TG.unlink(missing_ok=True)
        else:
            rollback=TG.with_name('.config-'+secrets.token_hex(6)+'.json')
            rollback.write_bytes(previous); os.chmod(rollback,0o600); rollback.replace(TG)
        try: run(['systemctl','restart','vpn-telegram'])
        except Exception: pass
        if isinstance(error,Rejected): raise
        raise Rejected('Служба vpn-telegram не перезапустилась. Прежняя конфигурация восстановлена.') from error
    return {'configured':True,'owner':owner,'username':username,'running':True,'message':'Бот привязан и служба перезапущена'}

def telegram_call(method,body,content_type):
    cfg=json.loads(TG.read_text())
    req=urllib.request.Request('https://api.telegram.org/bot'+cfg['token']+'/'+method,data=body,headers={'Content-Type':content_type})
    with telegram_opener().open(req,timeout=30) as r: result=json.load(r)
    if not result.get('ok'): raise Rejected('Telegram отклонил сообщение')
    return {'message_id':result['result']['message_id']}

def telegram(data):
    chat=data.get('chat_id'); text=data.get('text')
    if not isinstance(chat,int) or chat<=0 or not isinstance(text,str) or not 1<=len(text)<=3500:
        raise Rejected('Неверный получатель или сообщение')
    return telegram_call('sendMessage',json.dumps({'chat_id':chat,'text':text,'disable_web_page_preview':True}).encode(),'application/json')

# Fits the agent's 64 KiB request line after base64 and JSON framing.
TG_FILE_LIMIT=40000

def telegram_file(data):
    """Send one console-rendered file (config or QR PNG). Content is never logged."""
    chat=data.get('chat_id'); kind=data.get('kind'); name=data.get('filename'); caption=data.get('caption','')
    if not isinstance(chat,int) or chat<=0 or kind not in ('photo','document'): raise Rejected('Неверный получатель или тип файла')
    if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}',name): raise Rejected('Недопустимое имя файла')
    if not isinstance(caption,str) or len(caption)>1000: raise Rejected('Слишком длинная подпись')
    try: raw=base64.b64decode(data.get('data',''),validate=True)
    except (ValueError,TypeError): raise Rejected('Некорректные данные файла')
    if not 1<=len(raw)<=TG_FILE_LIMIT: raise Rejected('Недопустимый размер файла')
    if kind=='photo' and not raw.startswith(b'\x89PNG\r\n\x1a\n'): raise Rejected('Фото должно быть PNG')
    boundary='----vpnconsole'+secrets.token_hex(12); parts=[]
    def field(key,value):
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode())
    field('chat_id',str(chat))
    if caption: field('caption',caption)
    mime='image/png' if kind=='photo' else 'application/octet-stream'
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{kind}"; filename="{name}"\r\nContent-Type: {mime}\r\n\r\n'.encode()+raw+b'\r\n')
    parts.append(f'--{boundary}--\r\n'.encode())
    return telegram_call('sendPhoto' if kind=='photo' else 'sendDocument',b''.join(parts),'multipart/form-data; boundary='+boundary)

POLICY=Path('/opt/vpn-adblock/policy.json')
ADBLOCK_LOCK=Path('/opt/vpn-adblock/update.lock')

def policy_domains(values,label):
    """Same names the list compiler accepts. A numeric label fails the whole refresh."""
    if not isinstance(values,list) or len(values)>200: raise Rejected('Не более 200 доменов: '+label)
    result=[]
    for value in values:
        if not isinstance(value,str): raise Rejected('Некорректный домен')
        name=value.strip().lower().rstrip('.')
        if not name: continue
        labels=name.split('.')
        if (len(name)>253 or '.' not in name or re.fullmatch(r'[0-9.]+',name)
                or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part) for part in labels)):
            raise Rejected('Некорректный домен: '+label)
        if name not in result: result.append(name)
    return result

def update_filter_exceptions(data):
    if not POLICY.is_file(): raise Rejected('Локальный фильтр не установлен')
    # The compiler holds this lock for the whole refresh. Writing beside it leaves
    # the running pass on the old policy and the next start failing on the lock.
    ADBLOCK_LOCK.parent.mkdir(mode=0o700,exist_ok=True)
    with ADBLOCK_LOCK.open('a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise Rejected('Списки уже обновляются. Повторите после завершения.')
        policy=json.loads(POLICY.read_text())
        protected=policy.get('protected') or []
        allow=policy_domains(data.get('allow'),'исключения')
        deny=policy_domains(data.get('deny'),'дополнительные блокировки')
        # A protected root is already excluded, and a shorter name would be dropped
        # because it covers that root. A longer name can still be blocked, so it stays.
        covered=[name for name in allow+deny if any(item==name or item.endswith('.'+name) for item in protected if isinstance(item,str))]
        if covered: raise Rejected('Защищённые имена не меняются исключением: '+', '.join(covered[:5]))
        policy['allow']=allow; policy['deny']=deny
        temporary=POLICY.with_name('.policy-'+secrets.token_hex(6)+'.json')
        temporary.write_text(json.dumps(policy,ensure_ascii=False,indent=2)+'\n')
        os.chmod(temporary,0o600); temporary.replace(POLICY)
    run(['systemctl','start','--no-block','vpn-adblock-update.service'])
    return {'message':'Исключения фильтра записаны. Обновление списков запущено.','allow':allow,'deny':deny,'protected':protected}

def adblock_snapshot():
    state=json.loads(Path('/opt/vpn-adblock/status.json').read_text())
    if POLICY.is_file():
        policy=json.loads(POLICY.read_text())
        state['allow']=policy.get('allow') or []
        state['deny']=policy.get('deny') or []
        state['protected']=policy.get('protected') or []
    try: state['running']=run(['docker','inspect','vpn-adblock','--format','{{.State.Running}}'])=='true' and run(['dig','@127.0.0.1','ads.example.invalid','+short','+time=1','+tries=1'],3)=='0.0.0.0'
    except Exception: state['running']=False
    try: state['dns_interception']=service_active('vpn-adblock-dns')
    except Exception: state['dns_interception']=False
    state['next_update']=run(['systemctl','show','vpn-adblock-update.timer','--property=NextElapseUSecRealtime','--value'])
    return state

def dispatch(op,data):
    if op=='snapshot':
        result={}
        for key,fn in [('routing',route_snapshot),('updates',updates),('hysteria_users',lambda:read_db("SELECT id,username,quota,download,upload,expire_time,device_no,deleted,remark FROM account WHERE role='user' ORDER BY id")),
                       ('adblock',adblock_snapshot),('hysteria_core',hysteria_core_snapshot),
                       ('telegram',telegram_snapshot),
                       ('services',lambda:{'hysteria':run(['systemctl','is-active','h-ui']),'trusttunnel':run(['docker','inspect','trusttunnel-web','--format','{{.State.Status}}']),'hysteria_version':run(['/var/lib/h-ui/bin/hysteria-linux-amd64','version'])[:200]})]:
            try: result[key]=fn()
            except Exception: result[key]={'error':'Источник временно недоступен'}
        return result
    if op=='adblock.exceptions': return update_filter_exceptions(data)
    if op=='hysteria.core': return apply_hysteria_core(data)
    if op=='adblock.refresh':
        if data: raise Rejected('Некорректные параметры')
        run(['systemctl','start','--no-block','vpn-adblock-update.service'])
        return {'message':'Обновление локальных списков запущено. Результат — в разделе фильтрации.'}
    if op=='routes.check':
        return {'message':run(['/usr/local/sbin/hysteria-exit-switch','check'],60)}
    if op=='routes.apply': return apply_routes(data)
    if op=='updates.promote': return promote(data)
    if op=='updates.server': return server_update(data)
    if op=='telegram.configure': return configure_telegram(data)
    if op=='telegram.send': return telegram(data)
    if op=='telegram.file': return telegram_file(data)
    if op=='hysteria.create':
        name=data.get('username','')
        if not re.fullmatch('[a-zA-Z0-9_-]{6,32}',name): raise Rejected('Логин: 6–32 латинских символа')
        days=int(data.get('days',365)); devices=int(data.get('devices',3))
        if not 1<=days<=3650 or not 1<=devices<=100: raise Rejected('Неверный срок или лимит устройств')
        hui('POST','account/saveAccount',{'username':name,'pass':secrets.token_hex(16),'conPass':secrets.token_hex(16),'quota':-1,'expireTime':int((time.time()+days*86400)*1000),'deviceNo':devices,'deleted':0,'remark':'VPN Console'})
        created=read_db("SELECT id FROM account WHERE username=? AND role='user'",(name,))
        return {'message':'Пользователь Hysteria создан','id':created[0]['id'] if created else None}
    if op=='hysteria.delete':
        a=account(data.get('id'))
        hui('POST','hysteria2/hysteria2Kick',{'ids':[a['id']],'kickUtilTime':0})
        hui('POST','account/deleteAccount',{'id':a['id']})
        return {'message':'Пользователь Hysteria удалён'}
    if op=='hysteria.update':
        a=account(data.get('id'))
        days=data.get('days'); devices=data.get('devices'); quota=data.get('quota_gb')
        if type(days) is not int or not 1<=days<=3650 or type(devices) is not int or not 1<=devices<=100 or type(quota) is not int or not -1<=quota<=100000:
            raise Rejected('Некорректный срок, лимит устройств или квота')
        hui('POST','account/updateAccount',{'id':a['id'],'username':a['username'],'deviceNo':devices,'quota':quota*1024**3 if quota>=0 else -1,'expireTime':int((time.time()+days*86400)*1000)})
        return {'message':'Срок и лимиты Hysteria обновлены'}
    if op in ('hysteria.block','hysteria.unblock','hysteria.rotate','hysteria.export'):
        a=account(data.get('id'))
        if op=='hysteria.export':
            return hysteria_share(a)
        payload={'id':a['id'],'username':a['username']}
        if op=='hysteria.rotate': payload['conPass']=secrets.token_hex(16)
        else: payload['deleted']=1 if op=='hysteria.block' else 0
        hui('POST','account/updateAccount',payload)
        if op in ('hysteria.block','hysteria.rotate'):
            hui('POST','hysteria2/hysteria2Kick',{'ids':[a['id']],'kickUtilTime':0})
        return {'message':'Изменение Hysteria применено'}
    raise Rejected('Операция запрещена')

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(240)
        try:
            raw=self.rfile.readline(65537)
            if len(raw)>65536 or not raw.endswith(b'\n'): raise Rejected('Слишком большой запрос')
            q=json.loads(raw)
            if q['op']=='snapshot': result=dispatch(q['op'],q.get('data',{}))
            else:
                with LOCK: result=dispatch(q['op'],q.get('data',{}))
            response={'ok':True,'result':result}
        except Rejected as e: response={'ok':False,'error':str(e)}
        except Exception: response={'ok':False,'error':'Операция не завершена; проверьте состояние перед повтором'}
        self.wfile.write(json.dumps(response).encode()+b'\n')

if __name__=='__main__':
    os.umask(0o077)
    reconcile_hysteria_hold()
    Path(SOCKET).parent.mkdir(mode=0o750,exist_ok=True)
    Path(SOCKET).unlink(missing_ok=True)
    with socketserver.ThreadingUnixStreamServer(SOCKET,Handler) as server:
        os.chown(Path(SOCKET).parent,0,10001); os.chmod(Path(SOCKET).parent,0o750)
        os.chown(SOCKET,0,10001); os.chmod(SOCKET,0o660)
        server.serve_forever()
