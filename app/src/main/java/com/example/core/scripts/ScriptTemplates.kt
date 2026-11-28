package com.example.core.scripts

import android.util.Base64
import com.example.data.local.ServerEndpointEntity
import com.example.data.model.EndpointType
import org.json.JSONObject

object ScriptTemplates {

    fun generateGoogleAppsScript(
        secretKey: String,
        enableEncryption: Boolean = true,
        enableGzip: Boolean = true
    ): String = """
/**
 * ScriptTunnel v2 - Google Apps Script Encrypted & Compressed Relay
 * Deploy as: Web App -> Execute as: Me -> Who has access: Anyone
 * No VPS Required | Parallel Multi-Script Ready | DoH + HTTP/HTTPS Relay
 */
const TUNNEL_SECRET = "$secretKey";
const ENFORCE_ENCRYPTION = $enableEncryption;
const ENABLE_GZIP_RESPONSE = $enableGzip;

function doGet(e) {
  const params = (e && e.parameter) ? e.parameter : {};
  if (params.ping === "1") {
    if (params.token && params.token !== TUNNEL_SECRET) {
      return jsonOut({ ok: false, error: "unauthorized" });
    }
    return jsonOut({
      ok: true,
      edge: "google-apps-script",
      ts: Date.now(),
      enc: ENFORCE_ENCRYPTION,
      gzip: ENABLE_GZIP_RESPONSE
    });
  }
  return jsonOut({ ok: true, service: "ScriptTunnel Relay Active" });
}

function doPost(e) {
  try {
    if (!e || !e.postData || !e.postData.contents) {
      return jsonOut({ ok: false, error: "empty_body" });
    }
    const envelope = JSON.parse(e.postData.contents);
    let payloadBytes;

    if (envelope.enc === "mac" && envelope.data) {
      // MAC-only fast path (Telegram): HMAC verified, payload not xor-encrypted -> 1 service call instead of ~30
      const macPacket = Utilities.base64Decode(envelope.data);
      if (macPacket.length < 48) {
        return jsonOut({ ok: false, error: "hmac_auth_failed" });
      }
      const macKey = sha256Bytes(Utilities.newBlob(TUNNEL_SECRET).getBytes());
      const macNonce = macPacket.slice(0, 16);
      const macTag = macPacket.slice(16, 48);
      const macBody = macPacket.slice(48);
      const macExpected = Utilities.computeHmacSha256Signature(macNonce.concat(macBody), macKey);
      for (let i = 0; i < 32; i++) {
        if ((macTag[i] & 0xff) !== (macExpected[i] & 0xff)) {
          return jsonOut({ ok: false, error: "hmac_auth_failed" });
        }
      }
      payloadBytes = macBody;
    } else if (envelope.enc === true && envelope.data) {
      const rawPacket = Utilities.base64Decode(envelope.data);
      const decrypted = decryptStreamHmac(rawPacket, TUNNEL_SECRET);
      if (!decrypted) {
        return jsonOut({ ok: false, error: "hmac_auth_failed" });
      }
      payloadBytes = decrypted;
    } else if (!ENFORCE_ENCRYPTION && envelope.token === TUNNEL_SECRET && envelope.data) {
      payloadBytes = Utilities.base64Decode(envelope.data);
    } else {
      return jsonOut({ ok: false, error: "invalid_auth_or_encryption" });
    }

    if (envelope.comp === "gzip") {
      payloadBytes = Utilities.ungzip(Utilities.newBlob(payloadBytes, "application/x-gzip")).getBytes();
    }

    const req = JSON.parse(Utilities.newBlob(payloadBytes).getDataAsString("UTF-8"));

    // Action 1: DNS-over-HTTPS Query
    if (req.action === "doh" && req.dnsB64) {
      const dnsWire = Utilities.base64Decode(req.dnsB64);
      const dohRes = UrlFetchApp.fetch("https://dns.google/dns-query", {
        method: "post",
        contentType: "application/dns-message",
        headers: { "Accept": "application/dns-message" },
        payload: dnsWire,
        muteHttpExceptions: true
      });
      return respondEncrypted({
        ok: true,
        status: dohRes.getResponseCode(),
        dnsB64: Utilities.base64Encode(dohRes.getContent())
      });
    }

    // Action 2: Telemetry Sync Echo (Offline Queue Sync)
    if (req.action === "sync_ack") {
      return respondEncrypted({ ok: true, syncedAt: Date.now(), count: req.count || 0 });
    }

    // Action 2.1: Lona AI Brain Backup to Google Drive (+ ScriptProperties fallback)
    if (req.action === "lona_save" && req.brainJson) {
      let driveSaved = false;
      try {
        const folders = DriveApp.getFoldersByName("LonaAI");
        const folder = folders.hasNext() ? folders.next() : DriveApp.createFolder("LonaAI");
        const files = folder.getFilesByName("lona_ai_brain.json");
        if (files.hasNext()) {
          files.next().setContent(req.brainJson);
        } else {
          folder.createFile("lona_ai_brain.json", req.brainJson, MimeType.PLAIN_TEXT);
        }
        driveSaved = true;
      } catch (e) {}
      try {
        PropertiesService.getScriptProperties().setProperty("LONA_BRAIN_V4", req.brainJson);
      } catch (e2) {}
      return respondEncrypted({ ok: true, driveSaved: driveSaved, savedAt: Date.now() });
    }

    if (req.action === "lona_load") {
      let brain = "";
      try {
        const folders = DriveApp.getFoldersByName("LonaAI");
        if (folders.hasNext()) {
          const files = folders.next().getFilesByName("lona_ai_brain.json");
          if (files.hasNext()) brain = files.next().getBlob().getDataAsString("UTF-8");
        }
      } catch (e) {}
      if (!brain) {
        try { brain = PropertiesService.getScriptProperties().getProperty("LONA_BRAIN_V4") || ""; } catch (e2) {}
      }
      return respondEncrypted({ ok: true, brainJson: brain });
    }

    // Action 2.5: Batch HTTP/HTTPS Relay via UrlFetchApp.fetchAll
    if (req.action === "batch" && Array.isArray(req.items)) {
      const fetchReqs = [];
      const itemMeta = [];
      for (let i = 0; i < req.items.length; i++) {
        const item = req.items[i];
        const ch = {};
        if (item.headers) {
          for (const k in item.headers) {
            const lk = k.toLowerCase();
            if (lk === "host" || lk === "content-length" || lk === "connection" || lk === "accept-encoding" || lk === "transfer-encoding") {
              continue;
            }
            ch[k] = item.headers[k];
          }
        }
        const opts = {
          url: item.url,
          method: (item.method || "get").toLowerCase(),
          headers: ch,
          muteHttpExceptions: true,
          followRedirects: item.followRedirects !== false
        };
        if (item.bodyB64 && opts.method !== "get" && opts.method !== "head") {
          opts.payload = Utilities.base64Decode(item.bodyB64);
          for (const hk in ch) {
            if (hk.toLowerCase() === "content-type") { opts.contentType = ch[hk]; delete ch[hk]; break; }
          }
        }
        fetchReqs.push(opts);
        itemMeta.push(item);
      }
      let results = null;
      try {
        results = UrlFetchApp.fetchAll(fetchReqs);
      } catch (batchErr) {
        results = null;
      }
      const outItems = [];
      for (let i = 0; i < fetchReqs.length; i++) {
        try {
          const r = results ? results[i] : UrlFetchApp.fetch(fetchReqs[i].url, fetchReqs[i]);
          const rh = r.getAllHeaders();
          let bb = r.getContent();
          let be = "none";
          if (itemMeta[i].gzBody === true && bb.length > 200 && isCompressibleType(rh)) {
            const gz = Utilities.gzip(Utilities.newBlob(bb, "application/octet-stream")).getBytes();
            if (gz.length < bb.length) {
              bb = gz;
              be = "gzip";
            }
          }
          outItems.push({
            ok: true,
            status: r.getResponseCode(),
            headers: rh,
            bodyEnc: be,
            bodyB64: Utilities.base64Encode(bb)
          });
        } catch (itemErr) {
          outItems.push({ ok: false, error: String(itemErr) });
        }
      }
      return respondFast({ ok: true, items: outItems }, req.light === true);
    }

    // Action 3: HTTP/HTTPS Relay
    if (!req.url) {
      return jsonOut({ ok: false, error: "missing_url" });
    }

    const cleanHeaders = {};
    if (req.headers) {
      for (const k in req.headers) {
        const lk = k.toLowerCase();
        if (lk === "host" || lk === "content-length" || lk === "connection" || lk === "accept-encoding" || lk === "transfer-encoding") {
          continue;
        }
        cleanHeaders[k] = req.headers[k];
      }
    }

    const fetchOpts = {
      method: (req.method || "get").toLowerCase(),
      headers: cleanHeaders,
      muteHttpExceptions: true,
      followRedirects: req.followRedirects !== false
    };
    if (req.bodyB64 && fetchOpts.method !== "get" && fetchOpts.method !== "head") {
      fetchOpts.payload = Utilities.base64Decode(req.bodyB64);
      for (const hk in cleanHeaders) {
        if (hk.toLowerCase() === "content-type") { fetchOpts.contentType = cleanHeaders[hk]; delete cleanHeaders[hk]; break; }
      }
    }

    const res = UrlFetchApp.fetch(req.url, fetchOpts);
    const respHeaders = res.getAllHeaders();
    let bodyBytes = res.getContent();
    let bodyEnc = "none";
    // text bodies are gzipped before base64 (base64 of plain text barely compresses afterwards)
    if (req.gzBody === true && bodyBytes.length > 200 && isCompressibleType(respHeaders)) {
      const gz = Utilities.gzip(Utilities.newBlob(bodyBytes, "application/octet-stream")).getBytes();
      if (gz.length < bodyBytes.length) {
        bodyBytes = gz;
        bodyEnc = "gzip";
      }
    }
    return respondFast({
      ok: true,
      status: res.getResponseCode(),
      headers: respHeaders,
      bodyEnc: bodyEnc,
      bodyB64: Utilities.base64Encode(bodyBytes)
    }, req.light === true, req.nogz === true);
  } catch (err) {
    return jsonOut({ ok: false, error: String(err) });
  }
}

function respondFast(obj, isLight, noGz) {
  let rawBytes = Utilities.newBlob(JSON.stringify(obj)).getBytes();
  let compMode = "none";
  if (ENABLE_GZIP_RESPONSE && !noGz && rawBytes.length > 64) {
    const gz = Utilities.gzip(Utilities.newBlob(rawBytes)).getBytes();
    if (gz.length < rawBytes.length) {
      rawBytes = gz;
      compMode = "gzip";
    }
  }
  if (isLight) {
    return jsonOut({
      ok: true,
      enc: false,
      comp: compMode,
      data: Utilities.base64Encode(rawBytes)
    });
  }
  const encrypted = encryptStreamHmac(rawBytes, TUNNEL_SECRET);
  return jsonOut({
    ok: true,
    enc: true,
    comp: compMode,
    data: Utilities.base64Encode(encrypted)
  });
}

function respondEncrypted(obj) {
  return respondFast(obj, false);
}

function isCompressibleType(headers) {
  let ct = "";
  for (const k in headers) {
    if (k.toLowerCase() === "content-type") { ct = String(headers[k]).toLowerCase(); break; }
  }
  if (!ct) return false;
  return ct.indexOf("text/") === 0 || ct.indexOf("json") >= 0 || ct.indexOf("javascript") >= 0 ||
    ct.indexOf("xml") >= 0 || ct.indexOf("svg") >= 0;
}

function jsonOut(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}

function sha256Bytes(bytes) {
  return Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, bytes);
}

function encryptStreamHmac(plain, secret) {
  const key = sha256Bytes(Utilities.newBlob(secret).getBytes());
  const nonce = [];
  for (let i = 0; i < 16; i++) nonce.push(Math.floor(Math.random() * 256) - 128);
  const cipher = xorKeyStream(plain, key, nonce);
  const macInput = nonce.concat(cipher);
  const tag = Utilities.computeHmacSha256Signature(macInput, key);
  return nonce.concat(tag).concat(cipher);
}

function decryptStreamHmac(packet, secret) {
  if (!packet || packet.length < 48) return null;
  const key = sha256Bytes(Utilities.newBlob(secret).getBytes());
  const nonce = packet.slice(0, 16);
  const tag = packet.slice(16, 48);
  const cipher = packet.slice(48);
  const expected = Utilities.computeHmacSha256Signature(nonce.concat(cipher), key);
  for (let i = 0; i < 32; i++) {
    if ((tag[i] & 0xff) !== (expected[i] & 0xff)) return null;
  }
  return xorKeyStream(cipher, key, nonce);
}

function xorKeyStream(input, key, nonce) {
  const out = new Array(input.length);
  let counter = 0;
  let offset = 0;
  while (offset < input.length) {
    const cBytes = [
      (counter >>> 24) & 0xff,
      (counter >>> 16) & 0xff,
      (counter >>> 8) & 0xff,
      counter & 0xff
    ].map(b => b > 127 ? b - 256 : b);
    const block = sha256Bytes(key.concat(nonce).concat(cBytes));
    const n = Math.min(block.length, input.length - offset);
    for (let i = 0; i < n; i++) {
      out[offset + i] = ((input[offset + i] & 0xff) ^ (block[i] & 0xff));
      if (out[offset + i] > 127) out[offset + i] -= 256;
    }
    offset += n;
    counter++;
  }
  return out;
}
""".trimIndent()

    /** One Cloudflare Worker for both paths: WebSocket TCP tunnel + TGX raw-TCP sessions (see tgx/worker-unified.js). */
    fun generateCloudflareWorkerScript(secretKey: String, allowAnyHost: Boolean = true): String = """
/**
 * Edge Stream Service (v15-psiphon-bootstrap) - Tuned for Psiphon SSH/OSSH/Meek
 */
import { connect } from 'cloudflare:sockets';

const APP_SECRET = "$secretKey";
const ALLOW_ANY_DEST = $allowAnyHost;

const FALLBACK_B64 = [
  "cHJveHlpcC5meHhrLmRlZHluLmlv",
  "Y2RuLWFsbC54bi0tYjZnYWMuZXUub3Jn",
  "UHJveHlJUC5ERS5DTUxpdXNzc3MubmV0",
  "UHJveHlJUC5OTC5DTUxpdXNzc3MubmV0",
  "UHJveHlJUC5TRy5DTUxpdXNzc3MubmV0"
];
let _decodedRelays = null;
function getDefaultRelays() {
  if (_decodedRelays) return _decodedRelays;
  _decodedRelays = FALLBACK_B64.map(s => { try { return atob(s); } catch (_) { return ""; } }).filter(Boolean);
  return _decodedRelays;
}

const PANEL_HTML = String.raw`<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Psiphon Bootstrap Worker Panel</title>
<style>
body{margin:0;padding:14px;background:#0f1419;color:#e6e6e6;font:15px/1.6 system-ui,Tahoma,sans-serif}
h2{margin:0 0 8px;font-size:18px}
input,select{width:100%;box-sizing:border-box;padding:10px;margin:4px 0;border-radius:8px;border:1px solid #333;background:#1a222c;color:#fff;font-size:15px}
button{padding:10px 12px;margin:4px 2px;border:0;border-radius:8px;background:#2f6fed;color:#fff;font-size:14px}
button.g{background:#2a3441}button.r{background:#1f9d55;font-weight:bold}
#out{margin-top:10px;white-space:pre-wrap;word-break:break-word;direction:ltr;text-align:left;font:13px/1.5 ui-monospace,monospace}
.h{color:#7aa2ff;margin-top:10px;font-weight:bold}.ok{color:#4ade80}.bad{color:#f87171}.warn{color:#fbbf24}
.note{color:#9aa4b2;font-size:13px}
</style></head><body>
<h2>پنل تست ورکر (مخصوص روشن کردن سایفون)</h2>
<div class="note">این صفحه رو با VPN خاموش باز کن (مستقیم به workers.dev). همه‌ی تست‌ها از همین ورکر رد می‌شن.</div>
<input id="tok" placeholder="کلید (X-Tunnel-Auth)" autocomplete="off">
<button class="r" id="bAll">اجرای همه</button>
<button class="g" id="bSelf">ورکر→مقصد</button>
<button class="g" id="bEcho">ترتیب فریم</button>
<button class="g" id="bDl">دانلود</button>
<button class="g" id="bPar">۸ موازی</button>
<button class="g" id="bUp">آپلود</button>
<select id="dl">
<option value="speedtest.tele2.net|/1MB.zip">دانلود 1MB (tele2)</option>
<option value="speedtest.tele2.net|/10MB.zip">دانلود 10MB (tele2)</option>
<option value="ipv4.download.thinkbroadband.com|/5MB.zip">دانلود 5MB (thinkbroadband)</option>
</select>
<select id="up">
<option value="httpbin.org">آپلود به httpbin.org</option>
<option value="postman-echo.com">آپلود به postman-echo.com</option>
</select>
<button class="g" id="bCopy">کپی گزارش</button>
<div id="out"></div>
<script>
(function(){
var Q=function(i){return document.getElementById(i)};
var out=Q('out'),lines=[];
function P(t,c){var d=document.createElement('div');d.className=c||'';d.textContent=t;out.appendChild(d);lines.push(t);}
try{var q=new URLSearchParams(location.search).get('token');if(q)Q('tok').value=q;else if(sessionStorage.getItem('wt'))Q('tok').value=sessionStorage.getItem('wt');}catch(e){}
function tok(){var t=Q('tok').value.trim();try{sessionStorage.setItem('wt',t)}catch(e){}return t;}
function mk(path,extra){var u=new URL(location.href);u.pathname=path;u.search='?token='+encodeURIComponent(tok())+(extra||'');return u;}
function wsu(path,extra){var u=mk(path,extra);u.protocol=(location.protocol==='https:')?'wss:':'ws:';return u.toString();}
function enc(s){return new TextEncoder().encode(s);}
function fmtKB(b){return (b/1024).toFixed(0)+'KB';}

async function selfTest(){
  P('— ۱) ورکر → مقصد (بدون گوشی)','h');
  try{
    var r=await fetch(mk('/selftest').toString(),{cache:'no-store'});
    if(r.status===403){P('❌ کلید اشتباهه (403)','bad');return false;}
    var j=await r.json();
    P('colo='+j.colo+' country='+j.country+' | '+j.summary);
    var allOk=true;
    j.results.forEach(function(x){
      var good=x.ok;
      var tcpOnly=(x.firstMs===-1&&x.connectMs>=0&&!x.tls&&x.bytes===0);
      var line=(good?'✅ ':'❌ ')+x.name+' connect='+x.connectMs+'ms first='+x.firstMs+'ms bytes='+x.bytes+(x.err?(' err='+x.err.slice(0,60)):'');
      if(x.host==='example.com')line=(good?'✅ ':'⚠️ ')+x.name+' (مقصد پشت کلودفلره، انتظار خطا هست)';
      else if(!good)allOk=false;
      P(line,good?'ok':(x.host==='example.com'?'warn':'bad'));
    });
    return allOk;
  }catch(e){P('❌ '+e,'bad');return false;}
}

async function echoTest(bt){
  P('— ۲) ترتیب فریم‌ها (echo، binaryType='+bt+')','h');
  var N=200,sizes=[8,16,64,300,1400,1500,4000,16000,40000];
  var ws=new WebSocket(wsu('/echo','&bt='+bt));ws.binaryType='arraybuffer';
  var opened=await new Promise(function(res){ws.onopen=function(){res(true)};ws.onerror=function(){res(false)};setTimeout(function(){res(false)},8000);});
  if(!opened){P('❌ WebSocket باز نشد (کلید یا شبکه)','bad');return null;}
  var got=0,reorder=0,corrupt=0,last=-1,bytes=0,t0=performance.now(),mode='?';
  var done=new Promise(function(res){
    ws.onmessage=function(e){
      if(typeof e.data==='string'){try{mode=JSON.parse(e.data).mode}catch(x){}return;}
      var v=new DataView(e.data),seq=v.getUint32(0);got++;bytes+=e.data.byteLength;
      if(seq<last)reorder++;else last=seq;
      var u=new Uint8Array(e.data),bad=(seq<N&&u.length!==sizes[seq%9]);
      for(var i=4;i<u.length&&!bad;i++){if(u[i]!==((seq*31+i)&255))bad=true;}
      if(bad)corrupt++;
      if(got>=N)res();
    };
    setTimeout(res,15000);
  });
  for(var s=0;s<N;s++){var len=sizes[s%9],b=new Uint8Array(len);new DataView(b.buffer).setUint32(0,s);for(var i=4;i<len;i++)b[i]=(s*31+i)&255;ws.send(b);}
  ws.send('stat');
  await done;await new Promise(function(r){setTimeout(r,300)});
  var ms=Math.round(performance.now()-t0);try{ws.close()}catch(e){}
  var pass=(got===N&&reorder===0&&corrupt===0);
  P((pass?'✅ ':'❌ ')+'فریم‌ها: '+got+'/'+N+' | جابه‌جا='+reorder+' | خراب='+corrupt+' | '+fmtKB(bytes)+' در '+ms+'ms',pass?'ok':'bad');
  return {pass:pass,got:got,reorder:reorder,corrupt:corrupt};
}

function tunnel(host,port,parts,opt){
  opt=opt||{};
  return new Promise(function(resolve){
    var r={connected:false,err:'',bytes:0,first:-1,maxGap:0,why:'',chunks:[],route:'',connMs:-1};
    var ws=new WebSocket(wsu('/'));ws.binaryType='arraybuffer';
    var t0=performance.now(),last=t0,fin=false,iv=null,hard=null;
    function finish(why){
      if(fin)return;fin=true;r.why=why;r.total=Math.round(performance.now()-t0);
      clearInterval(iv);clearTimeout(hard);try{ws.close()}catch(e){}resolve(r);
    }
    hard=setTimeout(function(){finish('timeout')},opt.timeout||25000);
    iv=setInterval(function(){if(r.connected&&performance.now()-last>8000)finish('stalled');},500);
    ws.onopen=function(){ws.send(JSON.stringify({type:'CONNECT',host:host,port:port}));};
    ws.onmessage=function(e){
      if(typeof e.data==='string'){
        var j;try{j=JSON.parse(e.data)}catch(x){return}
        if(j.type==='CONNECTED'){r.connected=true;r.route=j.route;r.connMs=j.ms;last=performance.now();for(var i=0;i<parts.length;i++)ws.send(parts[i]);}
        else if(j.type==='ERROR'){r.err=j.message;finish('error');}
        return;
      }
      var now=performance.now();
      if(r.first<0)r.first=Math.round(now-t0);
      if(r.bytes>0&&now-last>r.maxGap)r.maxGap=now-last;
      last=now;r.bytes+=e.data.byteLength;r.chunks.push(new Uint8Array(e.data));
    };
    ws.onclose=function(){finish('closed')};
    ws.onerror=function(){if(!r.connected&&!r.err)r.err='ws-error';finish('error')};
  });
}
function joinChunks(ch){var n=0,i;for(i=0;i<ch.length;i++)n+=ch[i].length;var o=new Uint8Array(n),p=0;for(i=0;i<ch.length;i++){o.set(ch[i],p);p+=ch[i].length;}return o;}
function parseHttp(r){
  var all=joinChunks(r.chunks),txt=new TextDecoder('latin1').decode(all.subarray(0,Math.min(all.length,4096)));
  var k=txt.indexOf('\r\n\r\n');if(k<0)return null;
  var head=txt.slice(0,k),m=head.match(/^HTTP\/\d\.\d (\d+)/),cl=head.match(/content-length:\s*(\d+)/i);
  return {status:m?+m[1]:0,len:cl?+cl[1]:-1,bodyOff:k+4,bodyLen:all.length-(k+4),all:all};
}

async function dlOnce(host,path,want){
  var req=enc('GET '+path+' HTTP/1.0\r\nHost: '+host+'\r\nUser-Agent: curl/8\r\nConnection: close\r\n\r\n');
  var r=await tunnel(host,80,[req],{timeout:30000});
  var h=parseHttp(r);
  r.http=h;r.pass=!!(h&&h.status===200&&h.len>0&&h.bodyLen===h.len);
  return r;
}
async function dlTest(){
  var v=Q('dl').value.split('|'),host=v[0],path=v[1];
  P('— ۳) دانلود از طریق پروتکل ورکر: '+host+path,'h');
  var r=await dlOnce(host,path);
  if(r.err){P('❌ خطای ورکر: '+r.err,'bad');return {pass:false};}
  var h=r.http,spd=r.total>0?Math.round(r.bytes/1024/(r.total/1000)):0;
  var line=(r.pass?'✅ ':'❌ ')+'کامل='+(h?(h.bodyLen+'/'+h.len):'بدون هدر')+' | مسیر='+r.route+' | connect='+r.connMs+'ms | اولین بایت='+r.first+'ms | بیشترین وقفه='+Math.round(r.maxGap)+'ms | '+spd+'KB/s | پایان='+r.why;
  P(line,r.pass?'ok':'bad');
  if(!r.pass&&h&&h.status!==200)P('⚠️ مقصد تست جواب '+h.status+' داد؛ مقصد دیگه رو از لیست امتحان کن','warn');
  return {pass:r.pass};
}
async function parTest(){
  var v=Q('dl').value.split('|'),host=v[0],path=v[1];
  P('— ۴) ۸ اتصال هم‌زمان: '+host+path,'h');
  var t0=performance.now(),ps=[];
  for(var i=0;i<8;i++)ps.push(dlOnce(host,path));
  var rs=await Promise.all(ps),ok=0,stall=0,err=0;
  rs.forEach(function(r){if(r.pass)ok++;if(r.why==='stalled'||r.why==='timeout')stall++;if(r.err)err++;});
  var pass=(ok===8);
  P((pass?'✅ ':'❌ ')+'کامل: '+ok+'/8 | گیرکرده: '+stall+' | خطا: '+err+' | '+Math.round(performance.now()-t0)+'ms',pass?'ok':'bad');
  return {pass:pass,ok:ok,stall:stall};
}
async function upTest(){
  var host=Q('up').value;
  P('— ۵) آپلود با صحت محتوا (POST به '+host+')','h');
  var body='',i;for(i=1;i<=6000;i++)body+='line '+('000000'+i).slice(-6)+' abcdefghijklmnopqrstuvwxyz0123456789\n';
  var bb=enc(body);
  var head=enc('POST /post HTTP/1.0\r\nHost: '+host+'\r\nUser-Agent: curl/8\r\nContent-Type: text/plain\r\nContent-Length: '+bb.length+'\r\nConnection: close\r\n\r\n');
  var cuts=[1,1400,300,16000,64,40000,1500,8,70000],parts=[head],p=0,c=0;
  while(p<bb.length){var n=Math.min(cuts[c%cuts.length],bb.length-p);parts.push(bb.subarray(p,p+n));p+=n;c++;}
  var r=await tunnel(host,80,parts,{timeout:30000});
  if(r.err){P('❌ خطای ورکر: '+r.err,'bad');return {pass:false};}
  var h=parseHttp(r);
  if(!h||h.status!==200){P('⚠️ مقصد تست جواب نداد (status='+(h?h.status:'-')+' بایت='+r.bytes+' پایان='+r.why+'). مقصد دیگه رو امتحان کن. اگه چند مقصد همین‌طور بود، آپلود خرابه.','warn');return {pass:false,inconclusive:true};}
  var j=null;try{j=JSON.parse(new TextDecoder().decode(h.all.subarray(h.bodyOff)));}catch(e){}
  if(!j||typeof j.data!=='string'){P('⚠️ پاسخ JSON قابل خوندن نیست ('+h.bodyLen+'B)','warn');return {pass:false,inconclusive:true};}
  var d=j.data,same=(d===body);
  if(same)P('✅ '+fmtKB(bb.length)+' در '+parts.length+' فریم بدون تغییر و به‌ترتیب به مقصد رسید ('+r.total+'ms)','ok');
  else{var k=0;while(k<d.length&&k<body.length&&d[k]===body[k])k++;P('❌ محتوا فرق داره: مقصد '+d.length+'B گرفت، فرستاده‌شده '+body.length+'B | اولین تفاوت در بایت '+k,'bad');}
  return {pass:same};
}

var busy=false;
async function guard(fn){if(busy)return;busy=true;try{await fn();}catch(e){P('❌ '+e,'bad');}busy=false;}
Q('bSelf').onclick=function(){guard(selfTest)};
Q('bEcho').onclick=function(){guard(async function(){var a=await echoTest('arraybuffer');var b=await echoTest('blob');verdictEcho(a,b);})};
Q('bDl').onclick=function(){guard(dlTest)};
Q('bPar').onclick=function(){guard(parTest)};
Q('bUp').onclick=function(){guard(upTest)};
function verdictEcho(a,b){
  if(!a||!b)return;
  if(a.pass&&!b.pass)P('نتیجه: حالت blob (رفتار قدیمی) فریم‌ها رو جابه‌جا/خراب کرد ولی arraybuffer (فیکس فعلی) سالمه → باگ ترتیب واقعی بود.','warn');
  else if(a.pass&&b.pass)P('نتیجه: هر دو حالت سالمن → ترتیب فریم علت نبوده.','ok');
  else P('نتیجه: حتی arraybuffer هم خراب شد → مشکل در مسیر گوشی↔کلودفلر یا خود ورکره.','bad');
}
Q('bAll').onclick=function(){guard(async function(){
  out.innerHTML='';lines=[];
  P('شروع: '+new Date().toLocaleString()+' | '+location.host);
  var s=await selfTest();
  var a=await echoTest('arraybuffer'),b=await echoTest('blob');verdictEcho(a,b);
  var d=await dlTest(),p=await parTest(),u=await upTest();
  P('— خلاصه','h');
  P('ورکر→مقصد: '+(s?'سالم':'مشکل')+' | ترتیب فریم: '+((a&&a.pass)?'سالم':'مشکل')+' | دانلود: '+(d.pass?'سالم':'مشکل')+' | ۸ موازی: '+(p.pass?'سالم':'مشکل ('+p.ok+'/8)')+' | آپلود: '+(u.pass?'سالم':(u.inconclusive?'نامشخص':'مشکل')));
  if(s&&a&&a.pass&&d.pass&&p.pass&&(u.pass||u.inconclusive))P('ورکر و مسیر مستقیم سالمن؛ اگه تونل اپ هنوز گیر می‌کنه، مشکل سمت اپ/TUN یا شکل‌دهی TLS (DPI) هست نه ورکر.','ok');
  else P('بخشی از مسیر ورکر مشکل داره (بالا رو ببین). این گزارش رو بفرست.','bad');
})};
Q('bCopy').onclick=function(){var t=lines.join('\n');try{navigator.clipboard.writeText(t);P('کپی شد','ok');}catch(e){var ta=document.createElement('textarea');ta.value=t;document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove();P('کپی شد','ok');}};
})();
</script></body></html>
`;

const WS_DN_WINDOW = 6 * 1024 * 1024;
const WS_PENDING_MAX = 16 * 1024 * 1024;
const WS_REPLAY_MAX = 65536;
const FIRST_BYTE_MS = 5000;

const ISO_ID = Math.random().toString(36).slice(2, 8);
const ISO_BORN = Date.now();
const LIVE = new Map();
const RECENT = [];
let CONN_SEQ = 0;
let goodRelay = "";
const badRelay = new Map();

function markBad(p) {
  if (!p) return;
  badRelay.set(p, Date.now() + 120000);
  if (p === goodRelay) goodRelay = "";
  if (badRelay.size > 64) {
    const now = Date.now();
    for (const [k, until] of badRelay) { if (until < now) badRelay.delete(k); }
  }
}

function getRelayList(env, fromApp) {
  const split = (v) => v ? String(v).split(",").map(s => s.trim()).filter(Boolean) : [];
  const pinned = split(fromApp).concat(split(env && env.UPSTREAM_FALLBACK));
  const now = Date.now();
  if (goodRelay && (badRelay.get(goodRelay) || 0) > now) goodRelay = "";
  const defaults = getDefaultRelays();
  const rest = (goodRelay ? [goodRelay] : []).concat(defaults);
  const all = pinned.concat(rest.filter(x => !pinned.includes(x)));
  const alive = all.filter(x => !((badRelay.get(x) || 0) > now));
  return alive.length ? alive : defaults.slice();
}

function parseHostPort(entry, defPort) {
  let h = entry, p = defPort;
  const m = entry.match(/^(.+):(\d+)${'$'}/);
  if (m && !entry.includes("]")) { h = m[1]; p = Number(m[2]); }
  return { hostname: h, port: p, key: entry };
}

async function openSock(hostname, port, ms) {
  const s = connect({ hostname, port });
  let t;
  const opened = s.opened;
  opened.catch(() => {});
  const timeout = new Promise((_, rej) => { t = setTimeout(() => rej(new Error("connect timeout")), ms); });
  try {
    await Promise.race([opened, timeout]);
    return s;
  } catch (e) {
    try { s.close(); } catch (_) {}
    throw e;
  } finally {
    clearTimeout(t);
  }
}

async function handleWs(request, env) {
  const url = new URL(request.url);
  const auth = request.headers.get("X-Tunnel-Auth") || url.searchParams.get("token");
  if (auth !== APP_SECRET) {
    return new Response(
      "<!DOCTYPE html><html><head><title>Edge Telemetry</title></head><body><h3>Edge Telemetry Service</h3><p>Status: Operational</p></body></html>",
      { status: 200, headers: { "content-type": "text/html; charset=utf-8" } }
    );
  }

  const upgrade = request.headers.get("Upgrade");
  if (!upgrade || upgrade.toLowerCase() !== "websocket") {
    return new Response(JSON.stringify({ status: "ok", ver: "v15-psiphon-bootstrap" }), {
      status: 200,
      headers: { "content-type": "application/json" }
    });
  }

  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();
  try { server.binaryType = "arraybuffer"; } catch (_) {}
  let rxChain = Promise.resolve();

  let remoteSocket = null;
  let remoteWriter = null;
  let closed = false;
  let wsClosed = false;
  let connecting = false;
  let gotData = false;
  let viaRelay = false;
  let currentRelay = "";
  let retries = 0;
  let target = null;
  let replayable = true;
  let rxTotal = 0;
  let directFail = "";
  let sentSize = 0;
  const sentChunks = [];

  const bornAt = Date.now();
  const connId = ++CONN_SEQ;
  let upRecv = 0, upWr = 0, lastRxAt = 0, lastWrAt = 0, lastErr = "", endWhy = "";
  const pending = [];
  let pendingBytes = 0;
  let pumping = false;
  let dnSent = 0, dnAcked = 0, flowOn = false, dnWake = null;

  const wakeDn = () => { const f = dnWake; dnWake = null; if (f) { try { f(); } catch (_) {} } };
  const releaseWriter = () => { const w = remoteWriter; remoteWriter = null; if (w) { try { w.releaseLock(); } catch (_) {} } };

  const snap = () => ({
    id: connId, dst: target ? (target.host + ":" + target.port) : "-", route: viaRelay ? "proxy" : "direct", via: currentRelay,
    age: Date.now() - bornAt, up: upRecv, wr: upWr, rx: rxTotal, dn: dnSent, ack: dnAcked, pend: pendingBytes,
    sinceRx: lastRxAt ? Date.now() - lastRxAt : -1, sinceWr: lastWrAt ? Date.now() - lastWrAt : -1,
    gotData, retries, why: endWhy, err: lastErr, closed
  });
  LIVE.set(connId, snap);

  const cleanup = (fromWsClose = false) => {
    if (closed) return;
    const last = snap();
    closed = true;
    LIVE.delete(connId);
    RECENT.push(last);
    if (RECENT.length > 60) RECENT.shift();
    releaseWriter();
    try { if (remoteSocket) remoteSocket.close(); } catch (_) {}
    remoteSocket = null;
    pending.length = 0;
    pendingBytes = 0;
    wakeDn();
    if (!wsClosed) {
      wsClosed = true;
      try { if (!fromWsClose) server.close(1000, "done"); } catch (_) {}
    }
  };

  const fail = (err) => {
    if (!endWhy) endWhy = "worker-error: " + String(err && err.message ? err.message : err).slice(0, 120);
    try { if (!wsClosed) server.send(JSON.stringify({ type: "ERROR", message: String(err && err.message ? err.message : err) })); } catch (_) {}
    cleanup(false);
  };

  const toBytes = async (data) => data instanceof ArrayBuffer
    ? new Uint8Array(data)
    : ArrayBuffer.isView(data)
      ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      : new Uint8Array(await data.arrayBuffer());

  const writeToCurrent = async (bytes) => {
    const w = remoteWriter;
    if (closed || !w) return;
    let recorded = false;
    if (!gotData) {
      if (sentSize + bytes.byteLength <= WS_REPLAY_MAX) { sentChunks.push(bytes); sentSize += bytes.byteLength; recorded = true; }
      else replayable = false;
    }
    try {
      await w.write(bytes);
      upWr += bytes.byteLength;
      lastWrAt = Date.now();
    } catch (e) {
      lastErr = "write: " + String(e && e.message ? e.message : e).slice(0, 100);
      if (!closed && recorded && replayable) return;
      throw e;
    }
  };

  const pump = async () => {
    if (pumping) return;
    pumping = true;
    try {
      while (!closed && !connecting && remoteWriter && pending.length) {
        const c = pending.shift();
        pendingBytes -= c.byteLength;
        await writeToCurrent(c);
      }
    } catch (e) {
      pumping = false;
      fail(e);
      return;
    }
    pumping = false;
  };

  const canFailover = (sock) =>
    !gotData && !closed && sock === remoteSocket && replayable && retries < 4 &&
    (viaRelay || (sentSize > 0 && !target.noRelay));

  const pipeRemote = (sock) => {
    (async () => {
      const reader = sock.readable.getReader();
      let firstByteTimer = null;
      if (viaRelay && !gotData) {
        firstByteTimer = setTimeout(() => {
          if (!gotData && sock === remoteSocket && !closed) {
            lastErr = "first-byte timeout";
            try { sock.close(); } catch (_) {}
          }
        }, FIRST_BYTE_MS);
      }
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (firstByteTimer) { clearTimeout(firstByteTimer); firstByteTimer = null; }
          if (done) { if (sock === remoteSocket && !endWhy) endWhy = "remote-eof"; break; }
          if (sock !== remoteSocket || closed) break;
          if (value && value.byteLength > 0) {
            if (!gotData) { gotData = true; if (viaRelay && currentRelay) goodRelay = currentRelay; }
            rxTotal += value.byteLength;
            lastRxAt = Date.now();
            server.send(value);
            dnSent += value.byteLength;
            if (flowOn && (dnSent - dnAcked) > WS_DN_WINDOW) {
              await new Promise((res) => { dnWake = res; setTimeout(res, 400); });
            }
          }
        }
      } catch (e) {
        if (firstByteTimer) { clearTimeout(firstByteTimer); firstByteTimer = null; }
        lastErr = "read: " + String(e && e.message ? e.message : e).slice(0, 100);
        if (sock === remoteSocket && !endWhy) endWhy = "remote-error";
      }

      if (canFailover(sock)) {
        retries++;
        const wasRelay = viaRelay;
        try { server.send(JSON.stringify({ type: "INFO", event: wasRelay ? "proxy-dead" : "direct-dead", proxy: currentRelay })); } catch (_) {}
        if (wasRelay) markBad(currentRelay);
        connecting = true;
        releaseWriter();
        try {
          await attach(true);
          for (const c of sentChunks) {
            if (closed || !remoteWriter) break;
            await remoteWriter.write(c);
          }
          connecting = false;
          await pump();
          return;
        } catch (_) {
          connecting = false;
        }
      }
      if (sock === remoteSocket) {
        try {
          if (!wsClosed) {
            server.send(JSON.stringify({
              type: "INFO", event: "remote-end", rx: rxTotal, route: viaRelay ? "proxy" : "direct",
              why: endWhy || "remote-eof", up: upRecv, wr: upWr, age: Date.now() - bornAt, err: lastErr, retries
            }));
          }
        } catch (_) {}
        cleanup(false);
      }
    })();
  };

  const attach = async (useRelay) => {
    const candidates = useRelay
      ? getRelayList(env, target.relayParam).slice(0, 5).map(e => parseHostPort(e, target.port))
      : [{ hostname: target.host, port: target.port, key: "" }];
    let lastE = null;
    const tried = [];
    for (const c of candidates) {
      if (closed) throw new Error("ws closed");
      try {
        const s = await openSock(c.hostname, c.port, useRelay ? 3000 : 2500);
        if (closed) { try { s.close(); } catch (_) {} throw new Error("ws closed"); }
        releaseWriter();
        const old = remoteSocket;
        remoteSocket = s;
        if (old && old !== s) { try { old.close(); } catch (_) {} }
        remoteWriter = s.writable.getWriter();
        viaRelay = useRelay;
        currentRelay = c.key;
        pipeRemote(s);
        return;
      } catch (e) {
        lastE = e;
        tried.push(c.hostname + ":" + c.port);
        if (useRelay) markBad(c.key);
        if (closed) throw e;
      }
    }
    throw new Error((useRelay ? "relay failed [" : "direct failed [") + tried.join(", ") + "] " + (lastE ? lastE.message : ""));
  };

  const doConnect = async (host, port, relayParam, force) => {
    target = { host, port: Number(port), relayParam: relayParam || "", noRelay: false };
    connecting = true;
    const t0 = Date.now();
    try {
      if (force) {
        try { await attach(true); }
        catch (e) {
          directFail = "force-relay failed: " + String(e && e.message ? e.message : e).slice(0, 100);
          target.noRelay = true;
          await attach(false);
        }
      } else {
        try { await attach(false); }
        catch (e) {
          directFail = String(e && e.message ? e.message : e).slice(0, 140);
          await attach(true);
        }
      }
      if (!wsClosed) {
        server.send(JSON.stringify({
          type: "CONNECTED", ver: "v15-psiphon-bootstrap",
          route: viaRelay ? "proxy" : "direct", via: viaRelay ? currentRelay : "",
          ms: Date.now() - t0, directFail
        }));
      }
    } finally {
      connecting = false;
    }
    await pump();
  };

  server.addEventListener("message", async (event) => {
    try {
      if (typeof event.data === "string") {
        let ctrl = null;
        try { ctrl = JSON.parse(event.data); } catch (_) { return; }
        if (!ctrl || typeof ctrl !== "object") return;
        if (ctrl.type === "PING") { server.send(JSON.stringify({ type: "PONG", ts: Date.now() })); return; }
        if (ctrl.type === "STAT") {
          const nowT = Date.now();
          server.send(JSON.stringify({
            type: "STAT", ver: "v15-psiphon-bootstrap", age: nowT - bornAt,
            up: upRecv, wr: upWr, pend: pendingBytes, pendChunks: pending.length,
            rx: rxTotal, dnSent, dnAcked, flow: flowOn,
            sinceRx: lastRxAt ? nowT - lastRxAt : -1, sinceWr: lastWrAt ? nowT - lastWrAt : -1,
            route: viaRelay ? "proxy" : "direct", via: currentRelay, retries,
            connecting, writer: !!remoteWriter, pumping, gotData, err: lastErr, why: endWhy
          }));
          return;
        }
        if (ctrl.type === "ACK") {
          const n = Number(ctrl.n);
          if (Number.isFinite(n) && n > dnAcked) dnAcked = n;
          flowOn = true;
          wakeDn();
          return;
        }
        if (ctrl.type === "CONNECT" && ctrl.host && ctrl.port && !remoteSocket && !connecting) {
          if (!ALLOW_ANY_DEST && Number(ctrl.port) === 25) return;
          await doConnect(ctrl.host, ctrl.port, ctrl.proxyip, ctrl.forceProxy === true);
        }
      } else {
        if (closed) return;
        // v46: frames must be queued in arrival order. With binaryType "blob" every frame needed an async
        // arrayBuffer() and two back-to-back frames could be reordered -> corrupted TLS stream, silent server.
        const d = event.data;
        const sync = d instanceof ArrayBuffer || ArrayBuffer.isView(d);
        const take = (bytes) => {
          if (closed) return;
          upRecv += bytes.byteLength;
          if (pendingBytes + bytes.byteLength > WS_PENDING_MAX) { fail(new Error("upload buffer overflow")); return; }
          pending.push(bytes);
          pendingBytes += bytes.byteLength;
        };
        if (sync) {
          take(d instanceof ArrayBuffer ? new Uint8Array(d) : new Uint8Array(d.buffer, d.byteOffset, d.byteLength));
        } else {
          const prev = rxChain;
          const mine = (async () => { const b = new Uint8Array(await d.arrayBuffer()); await prev; take(b); })();
          rxChain = mine.catch(() => {});
          await mine;
        }
        await pump();
      }
    } catch (err) {
      fail(err);
    }
  });

  server.addEventListener("close", () => { if (!endWhy) endWhy = "client-close"; wsClosed = true; cleanup(true); });
  server.addEventListener("error", () => { if (!endWhy) endWhy = "client-ws-error"; wsClosed = true; cleanup(true); });

  return new Response(null, { status: 101, webSocket: client });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/ping" || url.searchParams.get("ping") === "1") {
      return new Response(JSON.stringify({
        ok: true, ver: "v15-psiphon-bootstrap",
        colo: (request.cf && request.cf.colo) || "", country: (request.cf && request.cf.country) || "", ts: Date.now()
      }), { headers: { "content-type": "application/json" } });
    }
    if (url.pathname === "/diag") {
      const authD = request.headers.get("X-Tunnel-Auth") || url.searchParams.get("token");
      if (authD !== APP_SECRET) return new Response("Unauthorized", { status: 403 });
      const live = [];
      for (const f of LIVE.values()) { try { live.push(f()); } catch (_) {} }
      return new Response(JSON.stringify({ ok: true, ver: "v15-psiphon-bootstrap", iso: ISO_ID, isoAge: Date.now() - ISO_BORN, live, recent: RECENT.slice(-20) }), {
        headers: { "content-type": "application/json", "cache-control": "no-store" }
      });
    }
    if (url.pathname === "/panel") {
      return new Response(PANEL_HTML, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
    }
    if (url.pathname === "/echo") {
      const authE = request.headers.get("X-Tunnel-Auth") || url.searchParams.get("token");
      if (authE !== APP_SECRET) return new Response("Unauthorized", { status: 403 });
      const upg = request.headers.get("Upgrade");
      if (!upg || upg.toLowerCase() !== "websocket") return new Response("expected websocket", { status: 426 });
      const pairE = new WebSocketPair();
      const [clientE, serverE] = Object.values(pairE);
      serverE.accept();
      const wantBlob = url.searchParams.get("bt") === "blob";
      try { serverE.binaryType = wantBlob ? "blob" : "arraybuffer"; } catch (_) {}
      let echoTotal = 0;
      serverE.addEventListener("message", async (ev) => {
        try {
          if (typeof ev.data === "string") {
            if (ev.data === "stat") serverE.send(JSON.stringify({ total: echoTotal, mode: wantBlob ? "blob" : "arraybuffer" }));
            return;
          }
          let b;
          if (wantBlob) { b = new Uint8Array(await ev.data.arrayBuffer()); }
          else if (ev.data instanceof ArrayBuffer) { b = new Uint8Array(ev.data); }
          else if (ArrayBuffer.isView(ev.data)) { b = new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength); }
          else { b = new Uint8Array(await ev.data.arrayBuffer()); }
          echoTotal += b.byteLength;
          serverE.send(b);
        } catch (_) {}
      });
      return new Response(null, { status: 101, webSocket: clientE });
    }
    if (url.pathname === "/selftest") {
      const authS = request.headers.get("X-Tunnel-Auth") || url.searchParams.get("token");
      if (authS !== APP_SECRET) return new Response("Unauthorized", { status: 403 });
      const enc = new TextEncoder();
      const dec = new TextDecoder();
      const probe = async (name, host, port, tls, reqText, ms) => {
        const t0 = Date.now();
        let connectMs = -1, firstMs = -1, bytes = 0, err = "", head = "", stallAfter = -1;
        let s = null;
        try {
          s = tls ? connect({ hostname: host, port }, { secureTransport: "on", allowHalfOpen: false }) : connect({ hostname: host, port });
          s.opened.catch(() => {});
          let t1;
          const to = new Promise((_, rej) => { t1 = setTimeout(() => rej(new Error("connect timeout")), ms); });
          try { await Promise.race([s.opened, to]); } finally { clearTimeout(t1); }
          connectMs = Date.now() - t0;
          if (reqText) {
            const w = s.writable.getWriter();
            await w.write(enc.encode(reqText));
            w.releaseLock();
          }
          const r = s.readable.getReader();
          const deadline = t0 + ms;
          let lastRx = Date.now();
          while (Date.now() < deadline) {
            let t2;
            const left = Math.max(50, deadline - Date.now());
            const v = await Promise.race([r.read(), new Promise((res) => { t2 = setTimeout(() => res({ timeout: true }), left); })]);
            clearTimeout(t2);
            if (v.timeout || v.done) break;
            if (firstMs < 0) firstMs = Date.now() - t0;
            lastRx = Date.now();
            bytes += v.value.byteLength;
            if (!head) head = dec.decode(v.value.slice(0, 80)).split("\r\n")[0];
            if (bytes >= 2000 && reqText) break;
          }
          stallAfter = Date.now() - lastRx;
        } catch (e) {
          err = String(e && e.message ? e.message : e).slice(0, 120);
        }
        try { if (s) s.close(); } catch (_) {}
        return { name, host, port, tls, ok: reqText ? bytes > 0 : connectMs >= 0, connectMs, firstMs, bytes, head, err, totalMs: Date.now() - t0 };
      };
      const get = (h, path) => "GET " + path + " HTTP/1.1\r\nHost: " + h + "\r\nUser-Agent: curl/8\r\nAccept: */*\r\nConnection: close\r\n\r\n";
      const results = await Promise.all([
        probe("github-https", "github.com", 443, true, get("github.com", "/"), 6000),
        probe("dns.google-https", "dns.google", 443, true, get("dns.google", "/resolve?name=example.com&type=A"), 6000),
        probe("example-http", "example.com", 80, false, get("example.com", "/"), 6000),
        probe("telegram-dc-tcp", "149.154.175.58", 443, false, "", 4000),
        probe("telegram-dc2-tcp", "149.154.167.51", 443, false, "", 4000),
        probe("google-5228-tcp", "mtalk.google.com", 5228, false, "", 4000),
        probe("psiphon-https", "psiphon.ca", 443, true, get("psiphon.ca", "/"), 6000),
        probe("instagram-https", "i.instagram.com", 443, true, get("i.instagram.com", "/"), 6000)
      ]);
      const okN = results.filter(x => x.ok).length;
      return new Response(JSON.stringify({
        ok: true, ver: "v15-psiphon-bootstrap", colo: (request.cf && request.cf.colo) || "", country: (request.cf && request.cf.country) || "",
        summary: okN + "/" + results.length + " ok", results
      }, null, 1), { headers: { "content-type": "application/json", "cache-control": "no-store" } });
    }
    if (url.pathname === "/egress") {
      const auth0 = request.headers.get("X-Tunnel-Auth") || url.searchParams.get("token");
      if (auth0 !== APP_SECRET) return new Response("Unauthorized", { status: 403 });
      try {
        const s = await openSock("ip-api.com", 80, 3000);
        const w = s.writable.getWriter();
        await w.write(new TextEncoder().encode("GET /json?fields=status,country,countryCode,query,isp,hosting HTTP/1.1\r\nHost: ip-api.com\r\nConnection: close\r\n\r\n"));
        const r = s.readable.getReader();
        const dec = new TextDecoder();
        let out = "";
        const t0 = Date.now();
        while (Date.now() - t0 < 3000) {
          const { value, done } = await r.read();
          if (done) break;
          out += dec.decode(value, { stream: true });
        }
        try { s.close(); } catch (_) {}
        return new Response(JSON.stringify({ colo: (request.cf && request.cf.colo) || "", egress: out.split("\r\n\r\n").slice(1).join("").trim() }), {
          headers: { "content-type": "application/json" }
        });
      } catch (e) {
        return new Response(JSON.stringify({ colo: (request.cf && request.cf.colo) || "", error: String(e) }), {
          headers: { "content-type": "application/json" }
        });
      }
    }
    return handleWs(request, env);
  }
};
""".trimIndent()

    fun generateTgxWorkerScript(secretKey: String, allowAnyHost: Boolean = true): String = """
/**
 * Edge Session Frame Worker (v14-tgx-only)
 */
import { connect } from 'cloudflare:sockets';

const APP_SECRET = "$secretKey";
const ALLOW_ANY_DEST = $allowAnyHost;

const TGX_IDLE_MS = 90000;
const TGX_DN_CAP = 4 * 1024 * 1024;
const TGX_HDR = 17;
const F_EOF = 1, F_ERR = 2, F_NOSESS = 4, F_GAP = 8;

function put64(b, o, n) {
  const hi = Math.floor(n / 4294967296);
  const lo = n - hi * 4294967296;
  b[o] = (hi >>> 24) & 255; b[o + 1] = (hi >>> 16) & 255; b[o + 2] = (hi >>> 8) & 255; b[o + 3] = hi & 255;
  b[o + 4] = (lo >>> 24) & 255; b[o + 5] = (lo >>> 16) & 255; b[o + 6] = (lo >>> 8) & 255; b[o + 7] = lo & 255;
}

function tgxFrame(flags, upAck, dnStart, data) {
  const d = data || new Uint8Array(0);
  const out = new Uint8Array(TGX_HDR + d.length);
  out[0] = flags;
  put64(out, 1, upAck);
  put64(out, 9, dnStart);
  out.set(d, TGX_HDR);
  return new Response(out, {
    status: 200,
    headers: { "content-type": "application/octet-stream", "cache-control": "no-store" }
  });
}

function hostAllowed(h, p) {
  h = String(h || "").toLowerCase();
  if (!(p > 0 && p < 65536)) return false;
  if (ALLOW_ANY_DEST) return p !== 25;
  if (h.endsWith(".telegram.org") || h === "telegram.org" || h.endsWith(".t.me")) return true;
  if (h.startsWith("149.154.") || h.startsWith("91.108.") || h.startsWith("95.161.") || h.startsWith("185.76.151.")) return true;
  if (h.startsWith("2001:b28:f23") || h.startsWith("2001:67c:4e8")) return true;
  return false;
}

function withTimeout(promise, ms, msg) {
  let t;
  const to = new Promise((_, rej) => { t = setTimeout(() => rej(new Error(msg || "timeout")), ms); });
  return Promise.race([promise, to]).finally(() => clearTimeout(t));
}

class TgxRawSession {
  constructor() {
    this.sock = null;
    this.writer = null;
    this.upNext = 0;
    this.writeChain = Promise.resolve();
    this.chunks = [];
    this.dnBase = 0;
    this.dnEnd = 0;
    this.eof = false;
    this.err = "";
    this.waiters = [];
    this.drain = null;
    this.closed = false;
    this.lastUse = Date.now();
  }

  async open(host, port) {
    this.sock = connect({ hostname: host, port: port });
    await withTimeout(this.sock.opened, 5000, "connect timeout");
    this.writer = this.sock.writable.getWriter();
    this.pump();
  }

  wake() {
    const w = this.waiters;
    this.waiters = [];
    for (const f of w) { try { f(); } catch (_) {} }
  }

  async pump() {
    const reader = this.sock.readable.getReader();
    try {
      while (!this.closed) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.length) {
          this.chunks.push({ start: this.dnEnd, data: value });
          this.dnEnd += value.length;
          this.wake();
          while (!this.closed && (this.dnEnd - this.dnBase) > TGX_DN_CAP) {
            await new Promise((r) => { this.drain = r; });
          }
        }
      }
    } catch (e) {
      this.err = String(e && e.message ? e.message : e);
    }
    this.eof = true;
    this.wake();
  }

  trim(ack) {
    if (ack <= this.dnBase) return;
    if (ack > this.dnEnd) ack = this.dnEnd;
    while (this.chunks.length) {
      const c = this.chunks[0];
      if (c.start + c.data.length <= ack) { this.chunks.shift(); continue; }
      if (c.start < ack) {
        this.chunks[0] = { start: ack, data: c.data.subarray(ack - c.start) };
      }
      break;
    }
    this.dnBase = ack;
    if (this.drain && (this.dnEnd - this.dnBase) <= TGX_DN_CAP) {
      const d = this.drain; this.drain = null; d();
    }
  }

  collect(from, max) {
    const parts = [];
    let got = 0;
    for (const c of this.chunks) {
      if (c.start + c.data.length <= from) continue;
      let part = c.start < from ? c.data.subarray(from - c.start) : c.data;
      if (got + part.length > max) part = part.subarray(0, max - got);
      parts.push(part);
      got += part.length;
      if (got >= max) break;
    }
    const out = new Uint8Array(got);
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }

  async write(uo, bytes) {
    if (uo > this.upNext) return false;
    const skip = this.upNext - uo;
    if (skip >= bytes.length) return true;
    const data = skip > 0 ? bytes.subarray(skip) : bytes;
    this.upNext += data.length;
    const w = this.writer;
    this.writeChain = this.writeChain.then(() => w.write(data)).catch((e) => {
      this.err = String(e && e.message ? e.message : e);
      this.eof = true;
      this.wake();
    });
    await this.writeChain;
    return true;
  }

  async read(dnAck, waitMs, max) {
    this.trim(dnAck);
    if (this.dnEnd <= dnAck && !this.eof && waitMs > 0) {
      await new Promise((resolve) => {
        let done = false;
        const fin = () => { if (!done) { done = true; resolve(); } };
        this.waiters.push(fin);
        setTimeout(fin, waitMs);
      });
      if (!this.eof && (this.dnEnd - dnAck) > 0 && (this.dnEnd - dnAck) < 16384) {
        await new Promise((r) => setTimeout(r, 35));
      }
    }
    const data = this.collect(dnAck, max);
    const atEnd = (dnAck + data.length) >= this.dnEnd;
    return { data, eof: this.eof && atEnd, start: dnAck };
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.eof = true;
    try { if (this.writer) this.writer.releaseLock(); } catch (_) {}
    try { if (this.sock) this.sock.close(); } catch (_) {}
    if (this.drain) { const d = this.drain; this.drain = null; d(); }
    this.wake();
  }
}

function numParam(v, d) {
  if (v === null || v === undefined || v === "") return d;
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? n : d;
}

async function serveTgx(request, url, holder, hooks) {
  const op = url.pathname.slice("/__tgx/".length);
  const q = url.searchParams;

  if (op === "o") {
    const host = q.get("h") || "";
    const port = numParam(q.get("p"), 0);
    if (!hostAllowed(host, port)) return tgxFrame(F_ERR, 0, 0, new TextEncoder().encode("host_not_allowed"));
    if (holder.sess) { try { holder.sess.close(); } catch (_) {} holder.sess = null; }
    const s = new TgxRawSession();
    try {
      await s.open(host, port);
    } catch (e) {
      return tgxFrame(F_ERR | F_EOF, 0, 0, new TextEncoder().encode("connect_failed: " + (e && e.message ? e.message : e)));
    }
    holder.sess = s;
    const init = new Uint8Array(await request.arrayBuffer());
    if (init.length) await s.write(0, init);
    s.lastUse = Date.now();
    return tgxFrame(0, s.upNext, 0, null);
  }

  const s = holder.sess;
  if (!s) return tgxFrame(F_NOSESS | F_EOF, 0, 0, null);
  s.lastUse = Date.now();

  if (op === "c") {
    s.close();
    holder.sess = null;
    if (hooks && hooks.onClose) hooks.onClose();
    return tgxFrame(F_EOF, s.upNext, s.dnEnd, null);
  }

  if (op === "x") {
    const uo = numParam(q.get("uo"), s.upNext);
    const dn = numParam(q.get("dn"), s.dnBase);
    const waitMs = Math.min(25000, numParam(q.get("w"), 0));
    const max = Math.min(1048576, Math.max(1024, numParam(q.get("m"), 524288)));
    const body = new Uint8Array(await request.arrayBuffer());
    let gap = false;
    if (body.length) {
      const ok = await s.write(uo, body);
      if (!ok) gap = true;
    }
    const r = await s.read(dn, waitMs, max);
    let flags = 0;
    if (r.eof) flags |= F_EOF;
    if (s.err) flags |= F_ERR;
    if (gap) flags |= F_GAP;
    if (r.eof && hooks && hooks.onClose) {
      s.close();
      holder.sess = null;
      hooks.onClose();
    }
    return tgxFrame(flags, s.upNext, r.start, r.data);
  }

  return new Response("bad op", { status: 400 });
}

export class TgxSession {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.holder = { sess: null };
    this.idle = null;
  }
  touch() {
    if (this.idle) clearTimeout(this.idle);
    this.idle = setTimeout(() => {
      if (this.holder.sess) { this.holder.sess.close(); this.holder.sess = null; }
    }, TGX_IDLE_MS);
  }
  async fetch(request) {
    this.touch();
    return await serveTgx(request, new URL(request.url), this.holder, {
      onClose: () => { if (this.idle) { clearTimeout(this.idle); this.idle = null; } }
    });
  }
}

const MEM_SESSIONS = new Map();
function sweepMem() {
  const now = Date.now();
  for (const [k, h] of MEM_SESSIONS) {
    if (!h.sess || h.sess.closed || now - h.sess.lastUse > TGX_IDLE_MS) {
      try { if (h.sess) h.sess.close(); } catch (_) {}
      MEM_SESSIONS.delete(k);
    }
  }
}

async function handleTgx(request, env) {
  const url = new URL(request.url);
  const auth = request.headers.get("X-Tunnel-Auth") || url.searchParams.get("t");
  if (auth !== APP_SECRET) return new Response("Unauthorized", { status: 403 });
  const sid = url.searchParams.get("sid") || "";
  if (!/^[A-Za-z0-9_-]{8,64}${'$'}/.test(sid)) return new Response("bad sid", { status: 400 });

  try {
    if (env && env.TGX) {
      return await env.TGX.get(env.TGX.idFromName(sid)).fetch(request);
    }
    if (MEM_SESSIONS.size > 64) sweepMem();
    let h = MEM_SESSIONS.get(sid);
    if (!h) { h = { sess: null }; MEM_SESSIONS.set(sid, h); }
    return await serveTgx(request, url, h, { onClose: () => MEM_SESSIONS.delete(sid) });
  } catch (e) {
    return tgxFrame(F_ERR | F_EOF, 0, 0, new TextEncoder().encode(String(e && e.message ? e.message : e)));
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/ping" || url.searchParams.get("ping") === "1") {
      return new Response(JSON.stringify({
        ok: true, ver: "v14-tgx-only", tgx: "tgx-2",
        tgxMode: (env && env.TGX) ? "durable-object" : "memory",
        colo: (request.cf && request.cf.colo) || "", ts: Date.now()
      }), { headers: { "content-type": "application/json" } });
    }
    if (url.pathname.startsWith("/__tgx/")) return handleTgx(request, env);
    return new Response(
      "<!DOCTYPE html><html><head><title>Edge Session</title></head><body><h3>Edge Session Service</h3><p>Status: Operational</p></body></html>",
      { status: 200, headers: { "content-type": "text/html; charset=utf-8" } }
    );
  }
};
""".trimIndent()

    data class BundleImportResult(
        val servers: List<ServerEndpointEntity>,
        val cleanGoogleIp: String,
        val cleanCfIp: String
    )

    fun encodeBundleUri(
        servers: List<ServerEndpointEntity>,
        cleanGoogleIp: String,
        cleanCfIp: String
    ): String {
        val arr = org.json.JSONArray()
        servers.forEach { ep ->
            arr.put(JSONObject().apply {
                put("name", ep.name)
                put("url", ep.url)
                put("key", ep.secretKey)
                put("type", ep.type)
                put("sni", ep.customSniHost)
                put("ip", ep.customCleanIp)
                put("w", ep.weight)
            })
        }
        val rootObj = JSONObject().apply {
            put("bundle", true)
            put("v", 1)
            put("googleIp", cleanGoogleIp)
            put("cfIp", cleanCfIp)
            put("servers", arr)
        }.toString()
        val b64 = Base64.encodeToString(rootObj.toByteArray(Charsets.UTF_8), Base64.NO_WRAP or Base64.URL_SAFE)
        return "azarakhshbundle://$b64"
    }

    fun decodeBundleUri(raw: String): BundleImportResult? {
        val trimmed = raw.trim()
        val jsonStr = when {
            trimmed.startsWith("azarakhshbundle://") || trimmed.startsWith("scriptvpnbundle://") -> {
                val b64 = trimmed.substringAfter("://")
                runCatching { String(Base64.decode(b64, Base64.URL_SAFE or Base64.DEFAULT), Charsets.UTF_8) }.getOrNull()
                    ?: return null
            }
            trimmed.startsWith("{") && trimmed.contains("\"bundle\"") -> trimmed
            else -> return null
        }
        return runCatching {
            val obj = JSONObject(jsonStr)
            val arr = obj.optJSONArray("servers") ?: return@runCatching null
            val list = mutableListOf<ServerEndpointEntity>()
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                list.add(
                    ServerEndpointEntity(
                        name = item.optString("name", "سرور ایمپورت‌شده"),
                        url = item.optString("url").trim(),
                        secretKey = item.optString("key", ""),
                        type = item.optString("type", EndpointType.GAS_SCRIPT.name),
                        customSniHost = item.optString("sni", ""),
                        customCleanIp = item.optString("ip", ""),
                        weight = item.optInt("w", 1),
                        isParallelActive = true
                    )
                )
            }
            BundleImportResult(
                servers = list.filter { it.url.isNotBlank() },
                cleanGoogleIp = obj.optString("googleIp", ""),
                cleanCfIp = obj.optString("cfIp", "")
            )
        }.getOrNull()
    }

    fun encodeShareUri(endpoint: ServerEndpointEntity): String {
        val json = JSONObject().apply {
            put("v", 2)
            put("name", endpoint.name)
            put("url", endpoint.url)
            put("key", endpoint.secretKey)
            put("type", endpoint.type)
            put("sni", endpoint.customSniHost)
            put("ip", endpoint.customCleanIp)
            put("w", endpoint.weight)
        }.toString()
        val b64 = Base64.encodeToString(json.toByteArray(Charsets.UTF_8), Base64.NO_WRAP or Base64.URL_SAFE)
        return "azarakhsh://$b64"
    }

    fun decodeShareUri(raw: String): ServerEndpointEntity? {
        val trimmed = raw.trim()
        if (com.example.network.VlessConfigParser.looksLikeXrayUri(trimmed)) {
            com.example.network.VlessConfigParser.parse(trimmed)?.let { return it }
        }
        if (com.example.network.WgConfigParser.looksLikeWireGuard(trimmed)) {
            com.example.network.WgConfigParser.parse(trimmed)?.let { return it }
        }
        if (com.example.network.DnsttConfigParser.looksLikeDnstt(trimmed)) {
            com.example.network.DnsttConfigParser.parse(trimmed)?.let { return it }
        }
        val jsonStr = when {
            trimmed.startsWith("azarakhsh://") || trimmed.startsWith("scriptvpn://") -> {
                val b64 = trimmed.substringAfter("://")
                runCatching {
                    String(Base64.decode(b64, Base64.URL_SAFE or Base64.DEFAULT), Charsets.UTF_8)
                }.getOrNull() ?: return null
            }
            trimmed.startsWith("{") -> trimmed
            else -> return null
        }
        return runCatching {
            val obj = JSONObject(jsonStr)
            val url = obj.getString("url").trim()
            val typeStr = obj.optString("type", EndpointType.GAS_SCRIPT.name)
            ServerEndpointEntity(
                name = obj.optString("name", "سرور واردشده"),
                url = url,
                secretKey = obj.optString("key", ""),
                type = typeStr,
                customSniHost = obj.optString("sni", ""),
                customCleanIp = obj.optString("ip", ""),
                weight = obj.optInt("w", 1),
                isParallelActive = true
            )
        }.getOrNull()
    }
}
