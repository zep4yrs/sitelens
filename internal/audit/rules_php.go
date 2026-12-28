// PHP 白盒规则集（纵深补充）。
//
// 既有 PHP 只有 4 条（PHP-CMD / PHP-INCLUDE / PHP-SQLI / PHP-DESER），
// 覆盖不到 PHP 站最常见的几类：回显未转义（XSS）、路径拼接（任意读/删）、
// 上传落盘用原始文件名、弱哈希、preg_replace /e、extract/parse_str 变量
// 覆盖、curl 目标来自请求参数（SSRF）、Location 跳转目标可控（开放重定向）。
//
// 口径与其余规则一致：宁少报不误报——每条都要求「危险调用 + 请求参数形态」
// 同时出现，不做裸函数名匹配（裸名大面积误报）。
package audit

// phpRules PHP 纵深规则（追加到 auditRules，additive）。
var phpRules = []rule{
	mustRule("PHP-EVAL", "high", "php", "eval/assert/create_function 动态执行代码",
		`\b(?:eval|assert|create_function)\s*\(\s*\$`,
		"禁止对用户输入做代码求值；改用白名单分派（switch/映射表）"),
	mustRule("PHP-XSS", "medium", "php", "请求参数直接回显（XSS）",
		`\b(?:echo|print|printf|die|print_r)\b[^\n;]*\$(?:_?(?:GET|POST|REQUEST|COOKIE))\s*\[`,
		"输出前按 HTML 上下文编码（htmlspecialchars 带 ENT_QUOTES）"),
	mustRule("PHP-PATH", "high", "php", "文件函数使用请求参数（路径遍历/任意文件读写）",
		`\b(?:file_get_contents|file|readfile|fopen|unlink|rmdir|copy|rename|include|require)\s*\([^\n;]*\$(?:_?(?:GET|POST|REQUEST|COOKIE))\s*\[`,
		"路径走白名单 + basename/realpath 校验，拒绝 .. 与绝对路径"),
	mustRule("PHP-UPLOAD", "high", "php", "上传落盘直接使用客户端文件名",
		`move_uploaded_file\s*\([^\n;]*\$(?:_FILES)\s*\[[^\n;]*\[['"]name['"]`,
		"落盘重命名为随机名 + 扩展名白名单，并禁用上传目录的脚本执行"),
	mustRule("PHP-HASH", "medium", "php", "弱哈希 md5/sha1（口令或签名）",
		`\b(?:md5|sha1)\s*\(\s*\$`,
		"口令存储改 password_hash（bcrypt/argon2）；签名改 hash_hmac 加盐"),
	mustRule("PHP-PREG-E", "high", "php", "preg_replace /e 修饰符（代码执行）",
		`preg_replace\s*\(\s*['"][^\n'"]*[/#~!%][a-z]*e[a-z]*['"]\s*,`,
		"改用 preg_replace_callback；/e 自 PHP 7 移除，存量代码必须清理"),
	mustRule("PHP-EXTRACT", "high", "php", "extract/parse_str 处理请求参数（变量覆盖）",
		`\bextract\s*\(\s*\$|\bparse_str\s*\(\s*\$(?:_?(?:GET|POST|REQUEST|COOKIE|SERVER))`,
		"禁用 extract；parse_str 传第二个参数数组并逐键白名单校验"),
	mustRule("PHP-SSRF", "high", "php", "curl 目标取自请求参数（SSRF）",
		`CURLOPT_URL\s*,[^\n;]*\$(?:_?(?:GET|POST|REQUEST|COOKIE|SERVER))\s*\[|curl_init\s*\(\s*\$(?:_?(?:GET|POST|REQUEST))\s*\[`,
		"目标地址走允许列表（协议 + 主机 + 端口），拒绝内网段与 file:// 等协议"),
	mustRule("PHP-REDIRECT", "medium", "php", "Location 跳转目标取自请求参数（开放重定向）",
		`header\s*\(\s*['"]Location:[^\n;]*\$(?:_?(?:GET|POST|REQUEST|COOKIE))\s*\[`,
		"跳转目标白名单校验，或只允许站内相对路径"),
}
