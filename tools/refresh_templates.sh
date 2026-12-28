#!/usr/bin/env bash
# 模板池刷新：从六个上游公开仓库拉最新模板，重建 packs/nuclei-templates.tar.gz。
#
# 为什么要独立脚本：update-nuclei 只镜像官方库；仓库里分发的这个包是「七来源
# 合包」（官方 http+协议族 / afrog / Wordfence / 40k / coffinxp / 极致攻防 /
# 自研协议精选 + legacy 旧语料），历史上靠手工拼装，几个月后没人知道怎么重放。
#
# 用法：bash tools/refresh_templates.sh [工作目录]
# 产物：packs/nuclei-templates.tar.gz（tar 属主归零，--no-same-owner 可直接解）
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/packs/nuclei-templates.tar.gz"
WORK="${1:-$(mktemp -d)}"
STAGE="$WORK/stage"

# 收录的 HTTP 类别：与 internal/nuclei/sync.go includeTop 同表（引擎只认这些）
HTTP_CATS="cves exposed-panels technologies vulnerabilities misconfiguration \
exposures default-logins takeovers miscellaneous fuzzing cnvd"

dl() { # dl <url> <out>
  [ -s "$2" ] || curl -fsSL --retry 3 --max-time 1800 -o "$2" "$1"
}

echo "[1/6] 官方 nuclei-templates（main）"
dl https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main "$WORK/official.tgz"
rm -rf "$WORK/official" && mkdir -p "$WORK/official"
tar xzf "$WORK/official.tgz" -C "$WORK/official" --strip-components=1
mkdir -p "$STAGE/http"
for c in $HTTP_CATS; do
  [ -d "$WORK/official/http/$c" ] || { echo "× 官方库缺少类别 $c" >&2; exit 1; }
  cp -r "$WORK/official/http/$c" "$STAGE/http/"
done
cp -r "$WORK/official/network" "$WORK/official/dns" "$WORK/official/ssl" "$STAGE/"

echo "[2/6] afrog-pocs（main）"
dl https://codeload.github.com/zan8in/afrog-pocs/zip/refs/heads/main "$WORK/afrog.zip"
rm -rf "$WORK/afrog" && mkdir -p "$WORK/afrog"
python3 - "$WORK/afrog.zip" "$WORK/afrog" <<'PY'
import os, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
for n in z.namelist():
    if n.endswith('/') or not n.endswith(('.yaml', '.yml')):
        continue
    rel = n.split('/', 1)[1] if '/' in n else n   # 去 afrog-pocs-main/ 根前缀
    if not rel:
        continue
    dst = os.path.join(sys.argv[2], rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, 'wb') as f:
        f.write(z.read(n))
PY
cp -r "$WORK/afrog" "$STAGE/afrog"

echo "[3/6] Wordfence CVE 镜像（main）"
dl https://codeload.github.com/topscoder/nuclei-wordfence-cve/tar.gz/refs/heads/main "$WORK/wordfence.tgz"
rm -rf "$WORK/wordfence" && mkdir -p "$WORK/wordfence"
tar xzf "$WORK/wordfence.tgz" -C "$WORK/wordfence" --strip-components=1
mkdir -p "$STAGE/community-wordfence/nuclei-templates"
cp -r "$WORK/wordfence/nuclei-templates/." "$STAGE/community-wordfence/nuclei-templates/"
cp "$WORK/wordfence/LICENSE" "$STAGE/community-wordfence/" 2>/dev/null || true

echo "[4/6] linuxadi/40k 合集（main）"
dl https://codeload.github.com/linuxadi/40k-nuclei-templates/tar.gz/refs/heads/main "$WORK/40k.tgz"
rm -rf "$WORK/40k" && mkdir -p "$WORK/40k"
tar xzf "$WORK/40k.tgz" -C "$WORK/40k" --strip-components=1
mkdir -p "$STAGE/community-40k"
cp -r "$WORK/40k/aditya" "$STAGE/community-40k/"

echo "[5/6] coffinxp + UltimateSec 极致攻防（main）"
dl https://codeload.github.com/coffinxp/nuclei-templates/tar.gz/refs/heads/main "$WORK/coffinxp.tgz"
rm -rf "$WORK/coffinxp" && mkdir -p "$WORK/coffinxp" "$STAGE/community-coffinxp"
tar xzf "$WORK/coffinxp.tgz" -C "$WORK/coffinxp" --strip-components=1
find "$WORK/coffinxp" -maxdepth 1 -name '*.yaml' -exec cp {} "$STAGE/community-coffinxp/" \;
cp "$WORK/coffinxp/README.md" "$STAGE/community-coffinxp/" 2>/dev/null || true
dl https://codeload.github.com/UltimateSec/ultimaste-nuclei-templates/tar.gz/refs/heads/main "$WORK/ultimatesec.tgz"
rm -rf "$WORK/ultimatesec" && mkdir -p "$WORK/ultimatesec"
tar xzf "$WORK/ultimatesec.tgz" -C "$WORK/ultimatesec" --strip-components=1
mkdir -p "$STAGE/community-ultimatesec"
cp -r "$WORK/ultimatesec/." "$STAGE/community-ultimatesec/"
rm -f "$STAGE/community-ultimatesec/qrcode.jpg"

echo "[6/6] 自研协议模板 + legacy 旧语料（从当前包继承）"
mkdir -p "$STAGE/curated-proto"
cp "$ROOT"/packs/src/protocol/protocol/*.yaml "$STAGE/curated-proto/"
if [ -s "$OUT" ]; then
  rm -rf "$WORK/legacy" && mkdir -p "$WORK/legacy"
  tar xzf "$OUT" -C "$WORK/legacy" ./legacy 2>/dev/null || true
  if [ -d "$WORK/legacy/legacy" ]; then
    rm -rf "$WORK/legacy/legacy/http/.mimosa"          # 历史误入的会话状态垃圾
    rm -f "$WORK/legacy/legacy/http/wappalyzer-mapping.yml"  # 非模板（wappalyzer 映射表）
    cp -r "$WORK/legacy/legacy" "$STAGE/legacy"
  fi
else
  echo "× 找不到现有 $OUT，legacy 旧语料无法继承（上游已无该布局）" >&2
  exit 1
fi

echo "打包 → $OUT"
tar czf "$OUT.new" -C "$STAGE" --owner=0 --group=0 --numeric-owner .
mv "$OUT.new" "$OUT"
echo "完成：$(du -h "$OUT" | cut -f1)  $(tar tzf "$OUT" | grep -cE '\.ya?ml$') 个模板文件"
echo "工作目录保留在 $WORK（复核后可删）"
