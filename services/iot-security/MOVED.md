# iot-security Worker

Moved from idarti-com `workers/iot-security` on 2026-12-03 (commit `b99dd84`). Route `idarti.com/api/iot/*`, CORS `*`.

Cut-over (Igor): repoint Cloudflare Workers Builds for this Worker to the FirmProof repo, root directory `/services/iot-security`, include path `services/iot-security/*`. Until then the idarti-com copy keeps deploying; do not edit both.
