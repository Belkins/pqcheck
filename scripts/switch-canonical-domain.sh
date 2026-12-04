#!/usr/bin/env bash
set -euo pipefail

# Atomic canonical-domain switchover for PQCheck.
# Refuses to run until the target custom domain resolves and serves HTTP 200 over HTTPS!
# Usage: bash scripts/switch-canonical-domain.sh pqcheck.vladyslavpodoliako.com

TARGET_HOST="${1:-pqcheck.vladyslavpodoliako.com}"
TARGET_ORIGIN="https://${TARGET_HOST}"
PQCHECK_DIR="/Users/vladislavpodolyako/Desktop/VladWebsite/pqcheck"
HUB_INDEX="/Users/vladislavpodolyako/Desktop/AI Products /10k mrr ideas/.hub-deploy/index.html"
CH62_MDX="/Users/vladislavpodolyako/Desktop/VladWebsite/ai-dive-deep/src/content/chapters/62-post-ai-cryptography.mdx"

echo "1. Verifying DNS + HTTPS readiness for ${TARGET_ORIGIN}..."
HTTP_CODE=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 10 "${TARGET_ORIGIN}/" || echo "000")
if [ "${HTTP_CODE}" != "200" ]; then
  echo "BLOCKED: ${TARGET_ORIGIN}/ returned HTTP ${HTTP_CODE} (expected 200)."
  echo "Add the CNAME record first (CNAME pqcheck -> 411a3fa842caf835.vercel-dns-016.com) and retry."
  exit 1
fi
echo "   OK: ${TARGET_ORIGIN}/ returned HTTP 200."

echo "2. Setting PQCHECK_PUBLIC_ORIGIN=${TARGET_ORIGIN} on Railway pqcheck-probe..."
cd "${PQCHECK_DIR}"
railway variables --service pqcheck-probe --set "PQCHECK_PUBLIC_ORIGIN=${TARGET_ORIGIN}"

echo "3. Updating web/index.html default OG meta URLs to ${TARGET_ORIGIN}..."
node -e '
  const fs = require("fs");
  const target = process.argv[1];
  const p = "web/index.html";
  const src = fs.readFileSync(p, "utf8");
  const next = src.replaceAll("https://pqcheck.vercel.app", target);
  if (next !== src) fs.writeFileSync(p, next);
' "${TARGET_ORIGIN}"

echo "4. Updating belkins.app hub tile to ${TARGET_ORIGIN}..."
if [ -f "${HUB_INDEX}" ]; then
  node -e '
    const fs = require("fs");
    const target = process.argv[1];
    const p = process.argv[2];
    const src = fs.readFileSync(p, "utf8");
    const next = src.replaceAll("https://pqcheck.vercel.app", target);
    if (next !== src) fs.writeFileSync(p, next);
  ' "${TARGET_ORIGIN}" "${HUB_INDEX}"
  (cd "$(dirname "${HUB_INDEX}")" && vercel --prod --yes)
fi

echo "5. Redeploying PQCheck frontend to Vercel..."
vercel --prod --yes

echo "6. Verifying live custom domain endpoints..."
for path in "/" "/pulse" "/r/github.com" "/og/github.com.png" "/trust/demo-pqcheck" "/.well-known/pqcheck-jwks.json"; do
  code=$(curl -sS -o /dev/null -w "%{http_code}" "${TARGET_ORIGIN}${path}")
  echo "   ${TARGET_ORIGIN}${path} -> HTTP ${code}"
done
echo "Done! Remember to commit web/index.html and update ${CH62_MDX} if desired."
