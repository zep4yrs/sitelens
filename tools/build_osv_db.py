"""生成随包 OSV 依赖漏洞库（internal/audit/osvdb/osv_db.json）。

用法：python3 tools/build_osv_db.py [输出路径]

数据源：api.osv.dev /v1/query（公开 API，无需凭据），按「生态 × 高频包」
查询后把 affected 的 SEMVER/ECOSYSTEM ranges 折成 versioncmp 区间串
（">=x,<y" / "<=z" / "" 表示所有版本），落盘成 internal/audit/sca.go 消费的
最小 JSON。库内嵌进二进制（go:embed），SCA 不再依赖用户自备 OSV 库。

取舍：
  - 只收高频包（npm/PyPI/Go/Packagist 各约 40 个），不是全量 OSV——全量
    数百 MB 进不了二进制；覆盖面靠这份清单，缺的包仍是 unknown（不臆造）。
  - 只收 SEMVER/ECOSYSTEM 区间，GIT commit hash 区间整条丢弃（不可比）。
"""
import json, urllib.request, re, time, sys

PKGS = {
 "npm": ["lodash","moment","axios","express","minimist","node-fetch","jsonwebtoken","qs","follow-redirects","ejs","handlebars","underscore","debug","semver","tar","ws","bootstrap","jquery","vue","react-dom","next","multer","body-parser","socket.io-parser","elliptic","ini","yargs-parser","word-wrap","ansi-regex","cross-spawn","path-to-regexp","send","serve-static","postcss","vite","esbuild","webpack","node-sass","got","request","xml2js","adm-zip","jszip","protobufjs","grunt","moment-timezone","mocha","angular"],
 "PyPI": ["requests","urllib3","django","flask","jinja2","pyyaml","pillow","cryptography","setuptools","numpy","pandas","scrapy","celery","aiohttp","tornado","sqlalchemy","werkzeug","markupsafe","paramiko","pyopenssl","lxml","beautifulsoup4","click","gunicorn","pip","virtualenv","psutil","certifi","idna","six","protobuf","protobuf4","tensorflow","torch","ansible","salt","mako","wheel","pyjwt","itsdangerous","redis","boto3"],
 "Go": ["golang.org/x/text","golang.org/x/net","golang.org/x/crypto","golang.org/x/sys","golang.org/x/image","golang.org/x/oauth2","github.com/gin-gonic/gin","github.com/labstack/echo/v4","github.com/labstack/echo","github.com/gorilla/websocket","github.com/go-chi/chi/v5","github.com/beego/beego/v2","github.com/gofiber/fiber/v2","github.com/valyala/fasthttp","github.com/jackc/pgx/v5","github.com/go-sql-driver/mysql","github.com/lib/pq","github.com/redis/go-redis/v9","github.com/golang-jwt/jwt/v4","github.com/dgrijalva/jwt-go","github.com/hashicorp/consul","github.com/containerd/containerd","github.com/docker/docker","k8s.io/kubernetes","helm.sh/helm/v3","github.com/prometheus/client_golang","github.com/etcd-io/etcd","github.com/grpc/grpc-go","google.golang.org/grpc","google.golang.org/protobuf","github.com/urfave/cli/v2","github.com/spf13/cobra","github.com/stretchr/testify","github.com/nats-io/nats-server/v2","github.com/caddyserver/caddy/v2","github.com/traefik/traefik/v2"],
 "Packagist": ["guzzlehttp/guzzle","guzzlehttp/psr7","symfony/http-kernel","symfony/http-foundation","symfony/process","symfony/yaml","symfony/console","symfony/validator","laravel/framework","laravel/framework","monolog/monolog","league/flysystem","doctrine/dbal","doctrine/orm","twig/twig","phpmailer/phpmailer","phpunit/phpunit","composer/composer","spomky-labs/otphp","firebase/php-jwt","lcobucci/jwt","dompdf/dompdf","mpdf/mpdf","phpoffice/phpspreadsheet","phpoffice/phpword","symfony/serializer","symfony/form","league/commonmark","erusev/parsedown","smarty/smarty","tymon/jwt-auth","intervention/image","nesbot/carbon","symfony/security-core","symfony/security-http","symfony/cache","symfony/mailer","symfony/routing","symfony/translation"],
}

def q(pkg, eco):
    body = json.dumps({"package":{"name":pkg,"ecosystem":eco}}).encode()
    req = urllib.request.Request("https://api.osv.dev/v1/query", data=body, headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(req, timeout=40) as r:
        return json.load(r)

NUM = re.compile(r"^\d+(\.\d+)*$")

def ver_ok(v):
    return bool(v) and bool(NUM.match(v))

def ranges_for(aff):
    out = []
    for rng in aff.get("ranges") or []:
        if rng.get("type") not in ("SEMVER","ECOSYSTEM"): continue
        events = rng.get("events") or []
        cur = None
        for ev in events:
            if "introduced" in ev:
                intd = ev["introduced"]
                cur = {"introduced": intd, "fixed": None, "last": None}
            elif "fixed" in ev and cur is not None:
                cur["fixed"] = ev["fixed"]; out.append(cur); cur=None
            elif "last_affected" in ev and cur is not None:
                cur["last"] = ev["last_affected"]; out.append(cur); cur=None
        if cur is not None: out.append(cur)
    return out

recs = []
seen = set()
for eco, pkgs in PKGS.items():
    for pkg in dict.fromkeys(pkgs):
        try:
            d = q(pkg, eco)
        except Exception as e:
            print("ERR", eco, pkg, e, file=sys.stderr); continue
        for v in d.get("vulns") or []:
            vid = v.get("id")
            summary = (v.get("summary") or "").replace("\n"," ")[:200]
            sev = (v.get("database_specific") or {}).get("severity","")
            for aff in v.get("affected") or []:
                ap = aff.get("package") or {}
                if ap.get("ecosystem") != eco or (ap.get("name") or "").lower() != pkg.lower(): continue
                for rg in ranges_for(aff):
                    intd, fixed, last = rg["introduced"], rg["fixed"], rg["last"]
                    if intd == "0" :
                        conds = []
                    elif ver_ok(intd):
                        conds = [">="+intd]
                    else:
                        conds = None
                    if fixed is not None:
                        if not ver_ok(fixed): conds = None
                        elif conds is not None: conds.append("<"+fixed)
                    elif last is not None:
                        if not ver_ok(last): conds = None
                        elif conds is not None: conds.append("<="+last)
                    else:
                        # no upper bound: introduced only
                        pass
                    if conds is None: continue
                    affected = ",".join(conds) if conds else ""
                    key = (vid, eco, pkg, affected)
                    if key in seen: continue
                    seen.add(key)
                    recs.append({"id":vid,"summary":summary,"severity":sev.lower(),
                                 "ecosystem":eco,"package":pkg,"affected":affected})
        time.sleep(0.05)
print("total records", len(recs), file=sys.stderr)
# compact
out = sys.argv[1] if len(sys.argv) > 1 else "internal/audit/osvdb/osv_db.json"
with open(out,"w") as f:
    json.dump({"vulns":recs}, f, ensure_ascii=False, separators=(",",":"))
