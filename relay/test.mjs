// Local checks of the relay's guards with a fake upstream. Run: node test.mjs
import worker from './worker.js';
const env = {GOLFKIT_API_KEY:'gk_live_TEST', APP_PASSCODE:'correct horse', UPLOAD_SIGNING_KEY:'k'.repeat(32), ALLOWED_ORIGINS:'https://golf.example', MAX_UPLOAD_MB:'1'};
const seen = [];
globalThis.fetch = async (url, init) => {
  seen.push({url, init});
  if (url.endsWith('/start_swing_analysis')) return new Response(JSON.stringify({jobId:'j1', status:'awaiting_upload', upload:{url:'https://store.example/put?sig=abc'}}), {status:200});
  if (url.startsWith('https://store.example/')) return new Response('', {status:200});
  return new Response(JSON.stringify({status:'ready'}), {status:200});
};
const R = (path, {method='POST', origin='https://golf.example', pass='correct horse', body, headers={}}={}) =>
  worker.fetch(new Request('https://relay.example' + path, {method, body, headers:{...(origin?{origin}:{}), ...(pass?{'x-coach-pass':pass}:{}), ...headers}}), env);
let fails = 0; const ok = (c, m) => { console.log((c ? 'ok   ' : 'FAIL ') + m); if (!c) fails++; };

ok((await R('/tool/get_swing_status', {origin:'https://evil.example', body:'{}'})).status === 403, 'other origin refused');
ok((await R('/tool/get_swing_status', {origin:null, body:'{}'})).status === 403, 'missing origin refused');
ok((await R('/tool/get_swing_status', {pass:'wrong', body:'{}'})).status === 401, 'wrong passcode refused');
ok((await R('/tool/search_courses', {body:'{}'})).status === 404, 'non-swing tool refused');
ok((await R('/tool/get_swing_status', {body:'[1]'})).status === 400, 'non-object body refused');
ok((await R('/tool/get_swing_status', {body:JSON.stringify({x:'a'.repeat(9000)})})).status === 413, 'oversized JSON refused');
ok((await R('/health', {method:'GET'})).status === 200, 'health ok');
const pre = await R('/tool/get_swing_status', {method:'OPTIONS', pass:null});
ok(pre.status === 204 && pre.headers.get('access-control-allow-origin') === 'https://golf.example', 'preflight for allowed origin');

seen.length = 0;
const st = await (await R('/tool/start_swing_analysis', {body:'{}'})).json();
ok(seen[0].init.headers.authorization === 'Bearer gk_live_TEST', 'key added server-side only');
ok(st.relayUpload?.token && !JSON.stringify(st).includes('gk_live'), 'upload token issued, key not echoed');

const vid = new Uint8Array(1000);
ok((await R('/upload', {method:'PUT', body:vid, headers:{'x-upload-token':'bad.token','content-length':'1000'}})).status === 403, 'forged upload token refused');
const forged = st.relayUpload.token.replace(/.$/, c => c === 'A' ? 'B' : 'A');
ok((await R('/upload', {method:'PUT', body:vid, headers:{'x-upload-token':forged,'content-length':'1000'}})).status === 403, 'tampered signature refused');
ok((await R('/upload', {method:'PUT', body:new Uint8Array(2*1048576), headers:{'x-upload-token':st.relayUpload.token,'content-length':String(2*1048576)}})).status === 413, 'video over size limit refused');
seen.length = 0;
const upr = await R('/upload', {method:'PUT', body:vid, headers:{'x-upload-token':st.relayUpload.token,'content-length':'1000','content-type':'video/mp4'}});
ok(upr.status === 200 && seen[0].url === 'https://store.example/put?sig=abc' && !seen[0].init.headers.authorization, 'upload goes only to the signed URL, without the key');
console.log(fails ? fails + ' failed' : 'all passed'); process.exit(fails ? 1 : 0);
