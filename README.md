# Swing coach

A phone-first web app for GolfKit's swing analysis. Record or pick a swing, and it shows the Swing Score, what cost points, key frames, fault checks, ball flight, coaching drills and metrics against tour ranges. History stays on the phone.

```
index.html             the whole app (static, no build step)
manifest.webmanifest   home screen app details
icon-*.png             home screen icons
relay/worker.js        Cloudflare Worker that holds the GolfKit key
relay/wrangler.toml    Worker settings, rate limits, allowed origin
relay/test.mjs         local checks of the relay's guards (node test.mjs)
```

## How the key is protected

- The `gk_live_` key exists only as an encrypted Worker secret (`GOLFKIT_API_KEY`). It is never in the page, the repo, the browser or a response. The relay adds the `Authorization: Bearer` header on its way out.
- The relay forwards eight tools only: `start_swing_analysis`, `get_swing_status`, `get_swing_score`, `get_swing_findings`, `get_swing_coaching`, `get_swing_frames`, `get_swing_metrics`, `delete_swing_analysis`. Course, tee time and every other tool return 404, so a leaked passcode cannot spend on anything else.
- Each call needs the relay passcode in an `x-coach-pass` header, compared in constant time. The passcode is stored in the phone's localStorage, separate from the key, and you can rotate it any time with `wrangler secret put APP_PASSCODE`.
- An Origin allowlist stops other websites from calling the relay from a visitor's browser. It does not stop curl, which can fake Origin; the passcode and limits cover that.
- Per-IP rate limits: 5 analysis starts or uploads a minute, 60 other calls a minute. Optional daily cap (default 20 analyses) through a KV counter.
- JSON bodies are capped at 8 KB and must be a JSON object. Videos are capped at 95 MB.
- Uploads normally go straight from the phone to GolfKit's signed upload URL, which carries no key. If the browser cannot PUT there (for example a CORS refusal), the relay carries the upload, but only to a URL it signed itself: it wraps the signed URL in an HMAC-SHA256 token (`UPLOAD_SIGNING_KEY`) that expires after 15 minutes. It cannot be used as an open proxy.
- Your prepaid GolfKit balance is the hard ceiling on any misuse. Keep it small.

## Setup

1. Sign up at https://golfkit.dev/app and create an API key. Add a small balance if the free starter credit runs out.
2. Make a free Cloudflare account. On your computer, install Node and run `npx wrangler login`.
3. In `relay/`, check `ALLOWED_ORIGINS` in `wrangler.toml`. It allows `https://golf.seangoodwin.blog` and `http://localhost:8000` (for testing on your computer). Remove localhost once you no longer need it.
4. Set the three secrets:
   ```
   npx wrangler secret put GOLFKIT_API_KEY
   npx wrangler secret put APP_PASSCODE
   npx wrangler secret put UPLOAD_SIGNING_KEY
   ```
   For the last two, paste the output of `openssl rand -base64 32`.
5. Optional daily cap: `npx wrangler kv namespace create COUNTER`, paste the id into `wrangler.toml`, remove the `#`s.
6. `npx wrangler deploy`. It prints the relay address, like `https://swing-coach-relay.<you>.workers.dev`.
7. Open the app, go to Setup, paste the relay address and passcode, tap Save, then Test connection (free).
8. On iPhone Safari, Share > Add to Home Screen.

## Not yet confirmed against GolfKit

GolfKit's public pages give the flow (start, upload to a signed URL, status, results) and the tool names, but not every field name in each response. The app reads the documented names (`jobId`, `upload.url`, `status`, `keyFrameImages`, `displayValue`, tour range, verdict) and tolerates common variants for the rest. Each result screen has a Raw responses panel, so the first real analysis will show exactly what came back. If `start_swing_analysis` needs a field (such as camera view), GolfKit rejects the call before charging and names the field; add it under Setup > Advanced.

Data note from GolfKit: Grassy keeps uploaded videos and results and may use them to improve its models. The app asks once before the first upload, and Delete in History calls `delete_swing_analysis`.

## Using your own key on one phone (no relay)

Setup > Connection > **My key on this phone**. Paste the key, tap **Save key**, then **Check key**.
The key is kept only in that browser's local storage and sent only to `https://api.golfkit.dev`.
It is never in this repo. Anyone holding the unlocked phone could read it, so use a test key or a
small balance. **Clear key** removes it. **Check key** sends an unknown field to `get_swing_status`,
which GolfKit rejects before charging, so it tells you whether GolfKit accepts calls from a web page.
If it says the browser could not reach GolfKit, or the video upload is refused, use the relay.
