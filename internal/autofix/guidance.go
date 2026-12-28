package autofix

import (
	"path"
	"regexp"
	"strings"
)

// These are remediation templates for rule IDs already supplied by the audit
// report. They never create findings. In ambiguous cases provide a review plan
// without putting speculative placeholder code into a patch.
func guidance(i Issue) (summary, check string) {
	switch i.Rule {
	case "GO-TLS":
		return "恢复服务端证书与主机名校验。私有证书请把签发方加入对应客户端的信任链。", "分别验证受信任证书和无效证书。前者应能访问，后者应返回明确错误。"
	case "GO-WEAKRAND":
		return "需要不可预测的随机字节时使用 crypto/rand，保留调用方的错误处理。模拟与采样可保留原实现。", "确认这段代码用于安全用途。检查读入长度和错误分支，不要依赖固定随机序列。"
	case "GO-HASH":
		return "用于新文件的完整性摘要时可迁移到 SHA-256。已有协议、存量摘要和口令存储需要单独设计迁移。", "核对存储长度、上下游格式与历史数据兼容性。对照已知输入验证摘要。"
	case "JAVA-DESER":
		return "先列出允许的对象类型和资源上限，再在读取之前配置 ObjectInputFilter。可以调整协议时优先使用固定结构的数据。", "用正常对象和不在允许列表中的对象做单元测试。类名和信任边界需要项目维护者确认。"
	case "JAVA-WEAKRAND":
		return "安全用途的随机数改用 SecureRandom。只替换无参构造，保留变量类型和调用方式。", "确认没有固定种子或可重放序列需求，再测试所有消费这组随机数的逻辑。"
	case "TS-WEAKRAND":
		return "在支持 Web Crypto 的浏览器中以安全随机值替换 Math.random，保留 [0, 1) 的数值范围。", "确认运行环境支持 Web Crypto。若用作令牌，请另行确定所需字节数，单个数值不能替代完整令牌。"
	case "TS-EVAL", "JS-EVAL":
		return "如果输入契约是 JSON，使用 JSON.parse 读取数据。表达式和脚本需要改成显式允许的操作。", "分别检查合法 JSON、格式错误和空值，并在解析后校验实际数据结构。"
	case "PHP-INCLUDE":
		return "将业务标识映射到明确允许的固定文件。未知标识应停止加载并返回错误。", "逐项核对映射与原有页面。未提供业务路由表时，不能猜测允许加载的文件。"
	case "JAVA-SQLI", "GO-SQLI", "TS-SQLI":
		return "保留固定的查询结构，把业务值交给数据库驱动绑定。表名、列名和排序方向应从固定选项中选择。", "验证空值、中文、引号和分页边界，核对返回集合和事务行为。"
	case "PY-PICKLE":
		if strings.Contains(i.Snippet, "yaml.load") {
			return "只读取基础配置时使用 yaml.safe_load，避免实例化自定义对象。", "用当前配置验证字段类型、空文档和自定义标签。需要自定义类型时请手工限定构造器。"
		}
		return "核对数据的来源和完整性。对外交换的数据应改用结构化格式，保留旧数据迁移方案。", "核对生产者与读取方使用的格式。不要把旧的序列化字节直接交给另一种解析器。"
	}
	if strings.Contains(i.Rule, "SECRET") || strings.HasPrefix(i.Rule, "GEN-") {
		return "核对敏感信息的使用范围，移到受控配置中。若是真实凭据，请安排轮换，清理历史副本。", "确认旧凭据已失效，配置和日志中不再出现明文。报告不会代替你轮换凭据。"
	}
	if strings.TrimSpace(i.Advice) != "" {
		return i.Advice, "核对调用方与数据来源。完成修改后运行相关回归测试，再对比两次报告。"
	}
	return "请结合调用上下文人工判断这条记录，暂时无法给出可靠的修改。", "在本地核对预期行为并补充对应的回归测试。"
}

// Guidance for decisions that depend on a project's data model. These are
// human-readable steps only. They never become comments in a patch or SARIF edits.
func manualSteps(i Issue) []string {
	switch i.Rule {
	case "JAVA-DESER":
		return []string{
			"从正常数据样本列出所需的根对象和嵌套类型，记录合理的深度、元素数与字节上限。",
			"在第一次读取前配置过滤器。明确拒绝清单之外的类型，超出限制时中止读取。",
			"核对旧版本对象能否正常读取。只记录失败类别，避免把对象原文写进日志。",
		}
	case "PHP-INCLUDE":
		return []string{
			"列出当前页面标识、对应文件和访问权限，确认哪些旧入口仍需保留。",
			"在服务端维护固定映射，先检查权限，再从映射里取得文件。不要把外部输入拼成路径。",
			"为不存在的页面和无权访问的页面分别定义响应，核对正常页面仍能加载。",
		}
	case "PY-PICKLE":
		if strings.Contains(i.Snippet, "yaml.load") {
			return nil
		}
		return []string{
			"列出仍在写入旧格式的服务和归档版本。来源无法确认的文件先隔离，不要直接读取。",
			"为新格式定义字段、类型与版本号。让写入方和读取方先在测试数据上完成往返校验。",
			"为可信的历史数据制定迁移与回退计划，保留备份并逐批核对条数和关键字段。",
		}
	case "JAVA-SQLI":
		return []string{"把查询中的业务值替换为 JDBC 参数占位符。", "使用 PreparedStatement 按顺序和类型绑定各值，复用原事务和连接管理。"}
	case "GO-SQLI":
		return []string{"核对当前驱动支持的参数占位符格式，保留原有的查询上下文。", "通过 QueryContext 或 ExecContext 的独立参数传递业务值，保留事务边界与错误处理。"}
	case "TS-SQLI":
		return []string{"确认实际使用的驱动或 ORM 支持哪种参数绑定方式。", "将静态查询与参数集合分别传给驱动，动态排序字段只允许来自固定映射。"}
	}
	return nil
}

var (
	pyImport   = regexp.MustCompile(`(?m)^import[ \t]+yaml[ \t]*\r?$`)
	pyShadow   = regexp.MustCompile(`(?m)(\byaml\s*[=:]|\bas\s+yaml\b|(?:def|class)\s+yaml\b|[(,]\s*yaml\s*[,)=]|from\s+\S+\s+import\s+(?:yaml|\*)|yaml\.(?:safe_)?load\s*=)`)
	pyBasic    = regexp.MustCompile(`^(?:return\s+|[a-zA-Z_]\w*\s*=\s*)yaml\.load\([ \t]*([a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*|open\([a-zA-Z_]\w*\))[ \t]*\)$`)
	javaImport = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+java\.util\.Random[ \t]*;[ \t]*\r?$`)
	javaShadow = regexp.MustCompile(`\b(?:class|interface|enum|record)\s+Random\b|\bimport\s+[^;]+\.\*;`)
	javaBasic  = regexp.MustCompile(`^(?:(?:private|public|protected|static|final)\s+)*(?:Random|var)\s+[A-Za-z_]\w*\s*=\s*new Random\(\);$`)
	browserUse = regexp.MustCompile(`\b(?:window|document|navigator)\.`)
	jsShadow   = regexp.MustCompile(`\b(?:const|let|var|class|function|import|as)\s+(?:Math|globalThis|Uint32Array|JSON|eval)\b|[(,{]\s*(?:Math|globalThis|Uint32Array|JSON|eval)\s*[,)=}:]|\b(?:JSON|Math|globalThis|Uint32Array|eval)\s*=(?:>|[^=])|\b(?:JSON|Math)\.\w+\s*=|\brequire\(|\bprocess\.`)
	tsRandom   = regexp.MustCompile(`^(?:(?:export\s+)?(?:const|let)\s+[A-Za-z_$][\w$]*(?:\s*:\s*number)?\s*=\s*|return\s+)Math\.random\(\);?$`)
	jsJSON     = regexp.MustCompile(`^(?:(?:const|let)\s+[A-Za-z_$][\w$]*\s*=\s*|return\s+)eval\(\s*(?:json|jsonText|rawJSON|jsonString|serializedJSON)\s*\);?$`)
)

func (s *Source) localEdits(i Issue) []Edit {
	if i.Line > s.lastSimpleLine {
		return nil
	}
	old := s.at(i.Line)
	line := strings.TrimSpace(old)
	ext := strings.ToLower(path.Ext(i.File))
	var updated string
	switch i.Rule {
	case "PY-PICKLE":
		if ext != ".py" || !s.pyYAML || !pyBasic.MatchString(line) {
			return nil
		}
		updated = strings.Replace(old, "yaml.load(", "yaml.safe_load(", 1)
	case "JAVA-WEAKRAND":
		if ext != ".java" || !s.javaRandom || !javaBasic.MatchString(line) {
			return nil
		}
		updated = strings.Replace(old, "new Random()", "new java.security.SecureRandom()", 1)
	case "TS-EVAL", "JS-EVAL", "TS-WEAKRAND":
		if ext != ".ts" && ext != ".tsx" && ext != ".js" && ext != ".jsx" {
			return nil
		}
		if i.Rule == "TS-WEAKRAND" {
			if !s.tsBrowser || !tsRandom.MatchString(line) {
				return nil
			}
			updated = strings.Replace(old, "Math.random()", "(globalThis.crypto.getRandomValues(new Uint32Array(1))[0] / 4294967296)", 1)
		} else if s.jsBindingsSafe && jsJSON.MatchString(line) {
			updated = strings.Replace(old, "eval(", "JSON.parse(", 1)
		} else {
			return nil
		}
	default:
		return nil
	}
	return []Edit{{i.Line, old, updated}}
}

// Decline uncertain quoted regions, comments and template literals. A missed
// suggestion is preferable to silently editing documentation or string data.
// Compute the boundary once per file rather than walking the prefix for
// every issue. Whitespace after a line continuation is treated as uncertain.
func (s *Source) simpleLines(python bool) int {
	for k := 1; k <= len(s.lines); k++ {
		v := s.at(k)
		if strings.Contains(v, `"""`) || strings.HasSuffix(strings.TrimRight(v, " \t"), "\\") {
			return k - 1
		}
		if python {
			if strings.Contains(v, "'''") {
				return k - 1
			}
		} else if strings.Contains(v, "/*") || strings.ContainsRune(v, 96) {
			return k - 1
		}
	}
	return len(s.lines)
}
