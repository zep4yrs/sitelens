/* SiteLens i18n（FE-07，5.2.x）
   ============================================================================
   UMD：浏览器挂 window.slI18n；Node（node --test / require）走 module.exports。
   职责：
     1) 字典：zh-CN 为源语言（键值即中文文案），en-US 必须键集合对称；
        覆盖导航/模式行/按钮/表单标签/状态提示/表头/严重度/空态/加载态/
        快捷键帮助/HTML 白名单文案（5.2.x 扩到 113 键）；
     2) t(key[, fallback][, vars])：当前语言 → zh-CN → fallback → null
        （返回 null 而不是键名，调用方可以 `t(k) || 中文默认` 平滑降级）；
        支持 {n} 具名插值（第二个参数传对象即 vars，兼容旧 t(key, fallback)）；
     3) apply(root)：扫描并替换
        [data-i18n] / [data-i18n-html]（白名单） / [data-i18n-aria-label] /
        [data-i18n-title] / [data-i18n-placeholder]；元素可带
        data-i18n-vars='{"n":3}' 提供插值变量。
   安全：data-i18n-html 只认 HTML_KEYS 白名单键，且插值值先转义；
        非白名单键退化为 textContent（文案表本身不能成为 HTML 注入面）。
   设计纪律：
     - 不改动 DOM 结构，只替换文本/属性，可重复调用（幂等）；
     - 与 common.js 的 PREFS.lang 联动：common.js 负责读取偏好并 setLang，
       本文件不直接读 localStorage（便于 node 测试与复用）；
     - 新增文案先加 zh-CN 键，再加 en-US 翻译；缺 en-US 时自动回退中文。
   ========================================================================== */
(function (root, factory) {
  "use strict";
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.slI18n = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var DEFAULT_LANG = "zh-CN";
  var SUPPORTED = ["zh-CN", "en-US", "ja-JP", "ko-KR", "de-DE", "fr-FR", "es-ES", "ru-RU"];

  /* 语言自称（设置页语言选项用本地语名；也是 normalize 时短码/变体的别名表） */
  var LANG_NAMES = {
    "zh-CN": "简体中文",
    "en-US": "English",
    "ja-JP": "日本語",
    "ko-KR": "한국어",
    "de-DE": "Deutsch",
    "fr-FR": "Français",
    "es-ES": "Español",
    "ru-RU": "Русский"
  };

  /* 短码 / 常见变体 → 受支持语言（zh-Hans / en-GB / ja / jp / ko / kr / de-AT / fr-CA / es-419 / ru） */
  var LANG_ALIASES = {
    zh: "zh-CN", en: "en-US", ja: "ja-JP", jp: "ja-JP", ko: "ko-KR", kr: "ko-KR",
    de: "de-DE", fr: "fr-FR", es: "es-ES", ru: "ru-RU"
  };

  var DICTS = {
    "zh-CN": {
      /* 顶栏导航（common.js topNavHTML 使用） */
      nav_scan: "综合扫描",
      nav_netsec: "网络层检测",
      nav_audit: "源码审计",
      nav_brute: "登录爆破",
      nav_batch: "批量扫描",
      nav_history: "历史",
      nav_intel: "情报库",
      nav_verified: "已验证漏洞",
      nav_settings: "设置",
      nav_feedback: "反馈",
      nav_chain: "攻击链",

      /* 左栏模式行（工作台五功能） */
      mode_scan: "综合扫描",
      mode_netsec: "网络层检测",
      mode_loginbrute: "登录爆破",
      mode_audit: "源码审计",
      mode_batch: "批量扫描",

      /* 通用动作 / 外壳 */
      theme_toggle: "切换明暗主题",
      side_toggle: "配置",
      skip_to_main: "跳到主要内容",
      keys_btn: "键盘快捷键",
      keys_dialog_title: "键盘快捷键",
      keys_dialog_close: "关闭快捷键帮助",
      keys_start: "开始扫描",
      keys_cancel: "取消扫描 / 关闭弹层",
      keys_export: "导出 JSON 结果",
      keys_ime_note: "输入法组合输入期间快捷键不触发。",

      /* 无障碍名称（aria-label / title） */
      a11y_main_nav: "主导航",
      a11y_mode_tabs: "功能模式",
      a11y_side_panel: "扫描配置面板",
      a11y_resize: "调整左栏宽度",
      a11y_progress: "进度",
      a11y_clear_url: "清空网址输入",
      a11y_dir_btn: "选择整个项目文件夹",
      a11y_dropzone: "选择文件或拖入文件夹",
      a11y_keys_btn: "键盘快捷键",
      a11y_preview_title: "登录页预览",
      a11y_theme_btn: "切换明暗主题",

      /* 主要按钮 */
      btn_start_scan: "开始扫描",
      btn_netsec_start: "开始检测",
      btn_loginbrute_start: "开始爆破",
      btn_audit_start: "开始审计",
      btn_batch_start: "开始批量扫描",
      btn_cancel_scan: "取消扫描",
      btn_export_json: "JSON",
      btn_export_csv: "明细 CSV",
      btn_export_wide: "宽表 CSV",
      btn_export_html: "交互报告",
      btn_export_md: "MD 报告",

      /* 表单标签（骨架示例，实际以 aria-label 直接写死为主） */
      url_label: "目标网址",
      ns_host_label: "网络层检测目标域名",
      lb_url_label: "登录页 URL",
      opt_cookie_label: "认证会话 Cookie",
      lb_cap_field_label: "验证码字段名",
      batch_urls_label: "批量扫描 URL 列表",

      /* ---- 扫描状态 / 提示（FE-07 扩展，5.2.x） ---- */
      toast_scan_started: "扫描已开始",
      toast_scan_cancelled: "已取消扫描",
      toast_scan_done: "扫描完成",
      toast_scan_failed: "扫描失败",
      toast_export_done: "导出已开始",
      toast_export_failed: "导出失败",
      toast_copy_ok: "已复制",
      toast_copy_failed: "复制失败",
      toast_net_error: "网络错误，请检查引擎服务",
      hint_url_required: "请输入目标网址",
      hint_scan_running: "扫描进行中，请稍候",
      hint_engine_down: "引擎服务无响应",

      /* ---- 空态 / 加载态 ---- */
      empty_no_result: "暂无扫描结果",
      empty_no_history: "暂无扫描历史",
      empty_no_intel: "未找到匹配条目",
      empty_no_chain: "暂无攻击链数据",
      loading_scanning: "扫描中…",
      loading_loading: "加载中…",
      loading_preparing: "准备中…",
      loading_skeleton: "内容加载中",

      /* ---- 结果列 / 表格表头 ---- */
      col_status: "状态",
      col_url: "URL",
      col_level: "级别",
      col_time: "时间",
      col_tech: "技术",
      col_method: "方法",
      col_endpoint: "端点",
      col_action: "操作",

      /* ---- 严重度 ---- */
      sev_critical: "严重",
      sev_high: "高危",
      sev_medium: "中危",
      sev_low: "低危",
      sev_info: "信息",

      /* ---- 通用动作 ---- */
      action_retry: "重试",
      action_refresh: "刷新",
      action_close: "关闭",
      action_copy: "复制",
      action_cancel: "取消",
      action_confirm: "确认",
      action_export: "导出",

      /* ---- 计数 / 时长（{n} 具名插值示例） ---- */
      count_items: "{n} 条",
      count_pages: "{n} 页",
      count_requests: "{n} 次请求",
      duration_sec: "{n} 秒",
      duration_min: "{n} 分钟",
      duration_hour: "{n} 小时",

      /* ---- 页面标题 ---- */
      page_scan: "扫描",
      page_history: "扫描历史",
      page_intel: "情报库",
      page_settings: "设置",
      page_audit: "源码审计",

      /* ---- 各功能主要提示 ---- */
      hint_batch_empty: "请粘贴至少一个 URL",
      hint_batch_running: "批量扫描进行中",
      hint_brute_authorized: "需要勾选授权确认",
      hint_netsec_target: "输入域名后开始检测",
      hint_audit_empty: "请选择文件或文件夹",

      /* ---- HTML 白名单文案（data-i18n-html 专用；含标记，插值值会被转义） ---- */
      msg_engine_down_html: "引擎服务无响应，请确认 <code>sitelens serve</code> 仍在运行",
      msg_shortcut_help_html: "按 <kbd>Esc</kbd> 关闭弹层",
      msg_count_html: "共 <b>{n}</b> 条",
      set_tab_look: "外观与个性化",
      set_tab_data: "数据管理",
      set_tab_engine: "引擎配置",
      set_tab_about: "关于与更新",
      set_tab_legal: "协议与声明",
      set_tab_desktop: "桌面端",
      set_search: "搜索设置项",
      set_no_match: "没有匹配的设置",
      set_clear_search: "清除搜索",
      set_look_theme: "主题模式",
      set_look_light: "浅色",
      set_look_dark: "深色",
      set_look_auto: "跟随系统",
      set_look_accent: "主题色",
      set_look_font: "字体大小",
      set_font_sm: "小",
      set_font_md: "标准",
      set_font_lg: "大",
      set_font_xl: "特大",
      set_look_lang: "语言",
      set_look_motion: "减少动态效果",
      set_look_motion_hint: "关闭视差、自动演示和页面转场。始终尊重系统的减少动态效果设置。",
      set_look_skin: "外观配置",
      set_skin_import: "导入",
      set_skin_export: "导出",
      set_skin_reset: "恢复默认外观",
      set_search_title: "搜索结果",
      page_title_chain: "攻击链视图",
      page_title_feedback: "反馈与诊断",
      page_title_intel: "漏洞情报库"
    },
    "en-US": {
      nav_scan: "Scan",
      nav_netsec: "Net Scan",
      nav_audit: "Code Audit",
      nav_brute: "Login Brute",
      nav_batch: "Batch",
      nav_history: "History",
      nav_intel: "Intel",
      nav_verified: "Verified",
      nav_settings: "Settings",
      nav_feedback: "Feedback",
      nav_chain: "Attack Chain",

      mode_scan: "Scan",
      mode_netsec: "Net Scan",
      mode_loginbrute: "Login Brute",
      mode_audit: "Code Audit",
      mode_batch: "Batch",

      theme_toggle: "Toggle light/dark theme",
      side_toggle: "Options",
      skip_to_main: "Skip to main content",
      keys_btn: "Keyboard shortcuts",
      keys_dialog_title: "Keyboard shortcuts",
      keys_dialog_close: "Close keyboard shortcuts",
      keys_start: "Start scan",
      keys_cancel: "Cancel scan / close overlay",
      keys_export: "Export JSON result",
      keys_ime_note: "Shortcuts are ignored while an IME composition is active.",

      a11y_main_nav: "Main navigation",
      a11y_mode_tabs: "Workbench modes",
      a11y_side_panel: "Scan options panel",
      a11y_resize: "Resize sidebar",
      a11y_progress: "Progress",
      a11y_clear_url: "Clear target URL",
      a11y_dir_btn: "Select project folder",
      a11y_dropzone: "Choose files or drop a folder",
      a11y_keys_btn: "Keyboard shortcuts",
      a11y_preview_title: "Login page preview",
      a11y_theme_btn: "Toggle light/dark theme",

      btn_start_scan: "Start scan",
      btn_netsec_start: "Start check",
      btn_loginbrute_start: "Start brute force",
      btn_audit_start: "Start audit",
      btn_batch_start: "Start batch scan",
      btn_cancel_scan: "Cancel scan",
      btn_export_json: "JSON",
      btn_export_csv: "Detail CSV",
      btn_export_wide: "Wide CSV",
      btn_export_html: "Interactive report",
      btn_export_md: "MD report",

      url_label: "Target URL",
      ns_host_label: "Target domain for network checks",
      lb_url_label: "Login page URL",
      opt_cookie_label: "Session cookie",
      lb_cap_field_label: "Captcha field name",
      batch_urls_label: "Batch URL list",

      /* ---- scan status / hints (FE-07 extension, 5.2.x) ---- */
      toast_scan_started: "Scan started",
      toast_scan_cancelled: "Scan cancelled",
      toast_scan_done: "Scan finished",
      toast_scan_failed: "Scan failed",
      toast_export_done: "Export started",
      toast_export_failed: "Export failed",
      toast_copy_ok: "Copied",
      toast_copy_failed: "Copy failed",
      toast_net_error: "Network error. Check the engine service.",
      hint_url_required: "Enter a target URL",
      hint_scan_running: "Scan in progress, please wait",
      hint_engine_down: "Engine service not responding",

      /* ---- empty / loading states ---- */
      empty_no_result: "No scan results yet",
      empty_no_history: "No scan history yet",
      empty_no_intel: "No matching entries",
      empty_no_chain: "No attack chain data",
      loading_scanning: "Scanning…",
      loading_loading: "Loading…",
      loading_preparing: "Preparing…",
      loading_skeleton: "Loading content",

      /* ---- result columns / table headers ---- */
      col_status: "Status",
      col_url: "URL",
      col_level: "Level",
      col_time: "Time",
      col_tech: "Technology",
      col_method: "Method",
      col_endpoint: "Endpoint",
      col_action: "Action",

      /* ---- severity ---- */
      sev_critical: "Critical",
      sev_high: "High",
      sev_medium: "Medium",
      sev_low: "Low",
      sev_info: "Info",

      /* ---- common actions ---- */
      action_retry: "Retry",
      action_refresh: "Refresh",
      action_close: "Close",
      action_copy: "Copy",
      action_cancel: "Cancel",
      action_confirm: "Confirm",
      action_export: "Export",

      /* ---- counts / durations ({n} named interpolation examples) ---- */
      count_items: "{n} items",
      count_pages: "{n} pages",
      count_requests: "{n} requests",
      duration_sec: "{n} s",
      duration_min: "{n} min",
      duration_hour: "{n} h",

      /* ---- page titles ---- */
      page_scan: "Scan",
      page_history: "Scan history",
      page_intel: "Intel library",
      page_settings: "Settings",
      page_audit: "Code audit",

      /* ---- feature hints ---- */
      hint_batch_empty: "Paste at least one URL",
      hint_batch_running: "Batch scan in progress",
      hint_brute_authorized: "Authorization confirmation required",
      hint_netsec_target: "Enter a domain to start",
      hint_audit_empty: "Choose files or a folder",

      /* ---- HTML-whitelisted copy (data-i18n-html; interpolated values escaped) ---- */
      msg_engine_down_html: "Engine service not responding. Make sure <code>sitelens serve</code> is still running.",
      msg_shortcut_help_html: "Press <kbd>Esc</kbd> to close the dialog.",
      msg_count_html: "<b>{n}</b> items in total",
      set_tab_look: "Appearance",
      set_tab_data: "Data",
      set_tab_engine: "Engine",
      set_tab_about: "About & updates",
      set_tab_legal: "Legal",
      set_tab_desktop: "Desktop",
      set_search: "Search settings",
      set_no_match: "No matching settings",
      set_clear_search: "Clear search",
      set_look_theme: "Theme mode",
      set_look_light: "Light",
      set_look_dark: "Dark",
      set_look_auto: "Follow system",
      set_look_accent: "Accent color",
      set_look_font: "Font size",
      set_font_sm: "Small",
      set_font_md: "Default",
      set_font_lg: "Large",
      set_font_xl: "Extra large",
      set_look_lang: "Language",
      set_look_motion: "Reduce motion",
      set_look_motion_hint: "Turns off parallax, auto demos and page transitions. The system reduce-motion setting is always respected.",
      set_look_skin: "Appearance config",
      set_skin_import: "Import",
      set_skin_export: "Export",
      set_skin_reset: "Reset appearance",
      set_search_title: "Search results",
      page_title_chain: "Attack chain",
      page_title_feedback: "Feedback & diagnostics",
      page_title_intel: "Vulnerability intel"
    },
    "ja-JP": {
      nav_scan: "総合スキャン", nav_netsec: "ネットワーク層検査", nav_audit: "コード監査", nav_brute: "ログイン試行",
      nav_batch: "一括スキャン", nav_history: "履歴", nav_intel: "脆弱性情報", nav_verified: "検証済み脆弱性",
      nav_settings: "設定", nav_feedback: "フィードバック", nav_chain: "攻撃チェーン", mode_scan: "総合スキャン",
      mode_netsec: "ネットワーク層検査", mode_loginbrute: "ログイン試行", mode_audit: "コード監査", mode_batch: "一括スキャン",
      theme_toggle: "ライト/ダークテーマを切り替え", side_toggle: "設定", skip_to_main: "メインコンテンツへスキップ", keys_btn: "キーボードショートカット",
      keys_dialog_title: "キーボードショートカット", keys_dialog_close: "ショートカットヘルプを閉じる", keys_start: "スキャン開始", keys_cancel: "スキャン中止 / ダイアログを閉じる",
      keys_export: "JSON 結果をエクスポート", keys_ime_note: "IME 変換中はショートカットが無効になります。", a11y_main_nav: "メインナビゲーション", a11y_mode_tabs: "機能モード",
      a11y_side_panel: "スキャン設定パネル", a11y_resize: "サイドバー幅を調整", a11y_progress: "進捗", a11y_clear_url: "URL をクリア",
      a11y_dir_btn: "プロジェクトフォルダを選択", a11y_dropzone: "ファイルを選択またはフォルダをドロップ", a11y_keys_btn: "キーボードショートカット", a11y_preview_title: "ログインページのプレビュー",
      a11y_theme_btn: "ライト/ダークテーマを切り替え", btn_start_scan: "スキャン開始", btn_netsec_start: "検査開始", btn_loginbrute_start: "ブルートフォース開始",
      btn_audit_start: "監査開始", btn_batch_start: "一括スキャン開始", btn_cancel_scan: "スキャン中止", btn_export_json: "JSON",
      btn_export_csv: "詳細 CSV", btn_export_wide: "ワイド CSV", btn_export_html: "インタラクティブレポート", btn_export_md: "MD レポート",
      url_label: "対象 URL", ns_host_label: "ネットワーク層検査の対象ドメイン", lb_url_label: "ログインページ URL", opt_cookie_label: "セッション Cookie",
      lb_cap_field_label: "キャプチャフィールド名", batch_urls_label: "一括スキャン URL リスト", toast_scan_started: "スキャンを開始しました", toast_scan_cancelled: "スキャンを中止しました",
      toast_scan_done: "スキャン完了", toast_scan_failed: "スキャン失敗", toast_export_done: "エクスポートを開始しました", toast_export_failed: "エクスポート失敗",
      toast_copy_ok: "コピーしました", toast_copy_failed: "コピー失敗", toast_net_error: "ネットワークエラー。エンジンサービスを確認してください", hint_url_required: "対象 URL を入力してください",
      hint_scan_running: "スキャン中です。しばらくお待ちください", hint_engine_down: "エンジンサービスが応答しません", empty_no_result: "スキャン結果はまだありません", empty_no_history: "スキャン履歴はまだありません",
      empty_no_intel: "一致する項目がありません", empty_no_chain: "攻撃チェーンのデータがありません", loading_scanning: "スキャン中…", loading_loading: "読み込み中…",
      loading_preparing: "準備中…", loading_skeleton: "読み込み中", col_status: "状態", col_url: "URL",
      col_level: "レベル", col_time: "時刻", col_tech: "技術", col_method: "メソッド",
      col_endpoint: "エンドポイント", col_action: "操作", sev_critical: "緊急", sev_high: "高",
      sev_medium: "中", sev_low: "低", sev_info: "情報", action_retry: "再試行",
      action_refresh: "更新", action_close: "閉じる", action_copy: "コピー", action_cancel: "キャンセル",
      action_confirm: "確認", action_export: "エクスポート", count_items: "{n} 件", count_pages: "{n} ページ",
      count_requests: "{n} リクエスト", duration_sec: "{n} 秒", duration_min: "{n} 分", duration_hour: "{n} 時間",
      page_scan: "スキャン", page_history: "スキャン履歴", page_intel: "脆弱性情報", page_settings: "設定",
      page_audit: "コード監査", hint_batch_empty: "URL を 1 つ以上入力してください", hint_batch_running: "一括スキャン中", hint_brute_authorized: "認可の確認が必要です",
      hint_netsec_target: "ドメインを入力して開始", hint_audit_empty: "ファイルまたはフォルダを選択してください", msg_engine_down_html: "エンジンサービスが応答しません。<code>sitelens serve</code> が動作中か確認してください", msg_shortcut_help_html: "<kbd>Esc</kbd> でダイアログを閉じます",
      msg_count_html: "合計 <b>{n}</b> 件",
      set_tab_look: "外観と個人設定",
      set_tab_data: "データ管理",
      set_tab_engine: "エンジン設定",
      set_tab_about: "バージョン情報と更新",
      set_tab_legal: "契約とライセンス",
      set_tab_desktop: "デスクトップ",
      set_search: "設定を検索",
      set_no_match: "一致する設定がありません",
      set_clear_search: "検索をクリア",
      set_look_theme: "テーマモード",
      set_look_light: "ライト",
      set_look_dark: "ダーク",
      set_look_auto: "システムに従う",
      set_look_accent: "テーマカラー",
      set_look_font: "文字サイズ",
      set_font_sm: "小",
      set_font_md: "標準",
      set_font_lg: "大",
      set_font_xl: "特大",
      set_look_lang: "言語",
      set_look_motion: "動きを減らす",
      set_look_motion_hint: "視差・自動デモ・ページ遷移を無効にします。OS の「動きを減らす」設定は常に尊重されます。",
      set_look_skin: "外観設定",
      set_skin_import: "読み込み",
      set_skin_export: "書き出し",
      set_skin_reset: "外観を初期化",
      set_search_title: "検索結果",
      page_title_chain: "攻撃チェーンビュー",
      page_title_feedback: "フィードバックと診断",
      page_title_intel: "脆弱性情報ライブラリ"
    },
    "ko-KR": {
      nav_scan: "종합 스캔", nav_netsec: "네트워크 점검", nav_audit: "코드 감사", nav_brute: "로그인 브루트포스",
      nav_batch: "일괄 스캔", nav_history: "기록", nav_intel: "취약점 정보", nav_verified: "검증된 취약점",
      nav_settings: "설정", nav_feedback: "피드백", nav_chain: "공격 체인", mode_scan: "종합 스캔",
      mode_netsec: "네트워크 점검", mode_loginbrute: "로그인 브루트포스", mode_audit: "코드 감사", mode_batch: "일괄 스캔",
      theme_toggle: "라이트/다크 테마 전환", side_toggle: "설정", skip_to_main: "본문으로 건너뛰기", keys_btn: "키보드 단축키",
      keys_dialog_title: "키보드 단축키", keys_dialog_close: "단축키 도움말 닫기", keys_start: "스캔 시작", keys_cancel: "스캔 취소 / 대화상자 닫기",
      keys_export: "JSON 결과 내보내기", keys_ime_note: "입력기 조합 중에는 단축키가 동작하지 않습니다.", a11y_main_nav: "주 내비게이션", a11y_mode_tabs: "기능 모드",
      a11y_side_panel: "스캔 설정 패널", a11y_resize: "사이드바 너비 조정", a11y_progress: "진행률", a11y_clear_url: "URL 지우기",
      a11y_dir_btn: "프로젝트 폴더 선택", a11y_dropzone: "파일 선택 또는 폴더 끌어다 놓기", a11y_keys_btn: "키보드 단축키", a11y_preview_title: "로그인 페이지 미리보기",
      a11y_theme_btn: "라이트/다크 테마 전환", btn_start_scan: "스캔 시작", btn_netsec_start: "점검 시작", btn_loginbrute_start: "브루트포스 시작",
      btn_audit_start: "감사 시작", btn_batch_start: "일괄 스캔 시작", btn_cancel_scan: "스캔 취소", btn_export_json: "JSON",
      btn_export_csv: "상세 CSV", btn_export_wide: "와이드 CSV", btn_export_html: "인터랙티브 보고서", btn_export_md: "MD 보고서",
      url_label: "대상 URL", ns_host_label: "네트워크 점검 대상 도메인", lb_url_label: "로그인 페이지 URL", opt_cookie_label: "세션 쿠키",
      lb_cap_field_label: "캡차 필드 이름", batch_urls_label: "일괄 스캔 URL 목록", toast_scan_started: "스캔을 시작했습니다", toast_scan_cancelled: "스캔을 취소했습니다",
      toast_scan_done: "스캔 완료", toast_scan_failed: "스캔 실패", toast_export_done: "내보내기를 시작했습니다", toast_export_failed: "내보내기 실패",
      toast_copy_ok: "복사 완료", toast_copy_failed: "복사 실패", toast_net_error: "네트워크 오류입니다. 엔진 서비스를 확인하세요", hint_url_required: "대상 URL을 입력하세요",
      hint_scan_running: "스캔이 진행 중입니다. 잠시만 기다리세요", hint_engine_down: "엔진 서비스 응답 없음", empty_no_result: "아직 스캔 결과가 없습니다", empty_no_history: "아직 스캔 기록이 없습니다",
      empty_no_intel: "일치하는 항목이 없습니다", empty_no_chain: "공격 체인 데이터가 없습니다", loading_scanning: "스캔 중…", loading_loading: "불러오는 중…",
      loading_preparing: "준비 중…", loading_skeleton: "콘텐츠 불러오는 중", col_status: "상태", col_url: "URL",
      col_level: "등급", col_time: "시간", col_tech: "기술", col_method: "메서드",
      col_endpoint: "엔드포인트", col_action: "작업", sev_critical: "심각", sev_high: "높음",
      sev_medium: "중간", sev_low: "낮음", sev_info: "정보", action_retry: "재시도",
      action_refresh: "새로고침", action_close: "닫기", action_copy: "복사", action_cancel: "취소",
      action_confirm: "확인", action_export: "내보내기", count_items: "{n}개", count_pages: "{n} 페이지",
      count_requests: "{n}회 요청", duration_sec: "{n}초", duration_min: "{n}분", duration_hour: "{n}시간",
      page_scan: "스캔", page_history: "스캔 기록", page_intel: "취약점 정보", page_settings: "설정",
      page_audit: "코드 감사", hint_batch_empty: "URL을 최소 하나 입력하세요", hint_batch_running: "일괄 스캔 진행 중", hint_brute_authorized: "인가 확인이 필요합니다",
      hint_netsec_target: "도메인을 입력하면 시작합니다", hint_audit_empty: "파일 또는 폴더를 선택하세요", msg_engine_down_html: "엔진 서비스 응답 없음. <code>sitelens serve</code>가 실행 중인지 확인하세요", msg_shortcut_help_html: "<kbd>Esc</kbd>로 대화상자를 닫습니다",
      msg_count_html: "총 <b>{n}</b>개",
      set_tab_look: "외관 및 개인화",
      set_tab_data: "데이터 관리",
      set_tab_engine: "엔진 설정",
      set_tab_about: "정보 및 업데이트",
      set_tab_legal: "약관 및 라이선스",
      set_tab_desktop: "데스크톱",
      set_search: "설정 검색",
      set_no_match: "일치하는 설정이 없습니다",
      set_clear_search: "검색 지우기",
      set_look_theme: "테마 모드",
      set_look_light: "라이트",
      set_look_dark: "다크",
      set_look_auto: "시스템 설정 따르기",
      set_look_accent: "테마 색",
      set_look_font: "글자 크기",
      set_font_sm: "작게",
      set_font_md: "보통",
      set_font_lg: "크게",
      set_font_xl: "아주 크게",
      set_look_lang: "언어",
      set_look_motion: "움직임 줄이기",
      set_look_motion_hint: "시차 효과·자동 데모·페이지 전환을 끕니다. 시스템의 '움직임 줄이기' 설정은 항상 존중됩니다.",
      set_look_skin: "외관 설정",
      set_skin_import: "가져오기",
      set_skin_export: "내보내기",
      set_skin_reset: "기본 외관 복원",
      set_search_title: "검색 결과",
      page_title_chain: "공격 체인 뷰",
      page_title_feedback: "피드백 및 진단",
      page_title_intel: "취약점 정보 라이브러리"
    },
    "de-DE": {
      nav_scan: "Komplett-Scan", nav_netsec: "Netzwerkprüfung", nav_audit: "Code-Audit", nav_brute: "Login-Bruteforce",
      nav_batch: "Batch-Scan", nav_history: "Verlauf", nav_intel: "Intel", nav_verified: "Verifiziert",
      nav_settings: "Einstellungen", nav_feedback: "Feedback", nav_chain: "Angriffskette", mode_scan: "Komplett-Scan",
      mode_netsec: "Netzwerkprüfung", mode_loginbrute: "Login-Bruteforce", mode_audit: "Code-Audit", mode_batch: "Batch-Scan",
      theme_toggle: "Hell/Dunkel-Design umschalten", side_toggle: "Optionen", skip_to_main: "Zum Hauptinhalt springen", keys_btn: "Tastenkürzel",
      keys_dialog_title: "Tastenkürzel", keys_dialog_close: "Tastenkürzel-Hilfe schließen", keys_start: "Scan starten", keys_cancel: "Scan abbrechen / Overlay schließen",
      keys_export: "JSON-Ergebnis exportieren", keys_ime_note: "Während der IME-Eingabe sind Kürzel deaktiviert.", a11y_main_nav: "Hauptnavigation", a11y_mode_tabs: "Funktionsmodi",
      a11y_side_panel: "Scan-Optionen", a11y_resize: "Seitenleiste anpassen", a11y_progress: "Fortschritt", a11y_clear_url: "Ziel-URL leeren",
      a11y_dir_btn: "Projektordner wählen", a11y_dropzone: "Dateien wählen oder Ordner ablegen", a11y_keys_btn: "Tastenkürzel", a11y_preview_title: "Login-Seiten-Vorschau",
      a11y_theme_btn: "Hell/Dunkel-Design umschalten", btn_start_scan: "Scan starten", btn_netsec_start: "Prüfung starten", btn_loginbrute_start: "Bruteforce starten",
      btn_audit_start: "Audit starten", btn_batch_start: "Batch-Scan starten", btn_cancel_scan: "Scan abbrechen", btn_export_json: "JSON",
      btn_export_csv: "Detail-CSV", btn_export_wide: "Breite CSV", btn_export_html: "Interaktiver Bericht", btn_export_md: "MD-Bericht",
      url_label: "Ziel-URL", ns_host_label: "Ziel-Domain für Netzwerkprüfung", lb_url_label: "Login-URL", opt_cookie_label: "Session-Cookie",
      lb_cap_field_label: "Captcha-Feldname", batch_urls_label: "Batch-URL-Liste", toast_scan_started: "Scan gestartet", toast_scan_cancelled: "Scan abgebrochen",
      toast_scan_done: "Scan abgeschlossen", toast_scan_failed: "Scan fehlgeschlagen", toast_export_done: "Export gestartet", toast_export_failed: "Export fehlgeschlagen",
      toast_copy_ok: "Kopiert", toast_copy_failed: "Kopieren fehlgeschlagen", toast_net_error: "Netzwerkfehler. Engine-Dienst prüfen.", hint_url_required: "Ziel-URL eingeben",
      hint_scan_running: "Scan läuft, bitte warten", hint_engine_down: "Engine-Dienst antwortet nicht", empty_no_result: "Noch keine Scan-Ergebnisse", empty_no_history: "Noch kein Scan-Verlauf",
      empty_no_intel: "Keine passenden Einträge", empty_no_chain: "Keine Angriffsketten-Daten", loading_scanning: "Scannen…", loading_loading: "Laden…",
      loading_preparing: "Vorbereiten…", loading_skeleton: "Inhalt wird geladen", col_status: "Status", col_url: "URL",
      col_level: "Stufe", col_time: "Zeit", col_tech: "Technologie", col_method: "Methode",
      col_endpoint: "Endpunkt", col_action: "Aktion", sev_critical: "Kritisch", sev_high: "Hoch",
      sev_medium: "Mittel", sev_low: "Niedrig", sev_info: "Info", action_retry: "Erneut versuchen",
      action_refresh: "Aktualisieren", action_close: "Schließen", action_copy: "Kopieren", action_cancel: "Abbrechen",
      action_confirm: "Bestätigen", action_export: "Exportieren", count_items: "{n} Einträge", count_pages: "{n} Seiten",
      count_requests: "{n} Anfragen", duration_sec: "{n} s", duration_min: "{n} min", duration_hour: "{n} h",
      page_scan: "Scan", page_history: "Scan-Verlauf", page_intel: "Intel-Bibliothek", page_settings: "Einstellungen",
      page_audit: "Code-Audit", hint_batch_empty: "Mindestens eine URL einfügen", hint_batch_running: "Batch-Scan läuft", hint_brute_authorized: "Autorisierungsbestätigung erforderlich",
      hint_netsec_target: "Domain eingeben und starten", hint_audit_empty: "Dateien oder Ordner wählen", msg_engine_down_html: "Engine-Dienst antwortet nicht. Prüfen, ob <code>sitelens serve</code> läuft.", msg_shortcut_help_html: "Mit <kbd>Esc</kbd> den Dialog schließen.",
      msg_count_html: "Insgesamt <b>{n}</b> Einträge",
      set_tab_look: "Optik & Anpassung",
      set_tab_data: "Daten",
      set_tab_engine: "Engine",
      set_tab_about: "Info & Updates",
      set_tab_legal: "Rechtliches",
      set_tab_desktop: "Desktop",
      set_search: "Einstellungen durchsuchen",
      set_no_match: "Keine passenden Einstellungen",
      set_clear_search: "Suche löschen",
      set_look_theme: "Design-Modus",
      set_look_light: "Hell",
      set_look_dark: "Dunkel",
      set_look_auto: "Wie System",
      set_look_accent: "Akzentfarbe",
      set_look_font: "Schriftgröße",
      set_font_sm: "Klein",
      set_font_md: "Standard",
      set_font_lg: "Groß",
      set_font_xl: "Sehr groß",
      set_look_lang: "Sprache",
      set_look_motion: "Animation reduzieren",
      set_look_motion_hint: "Schaltet Parallaxe, automatische Demos und Seitenübergänge ab. Die Systemeinstellung wird immer respektiert.",
      set_look_skin: "Design-Konfiguration",
      set_skin_import: "Importieren",
      set_skin_export: "Exportieren",
      set_skin_reset: "Standarddesign",
      set_search_title: "Suchergebnisse",
      page_title_chain: "Angriffsketten-Ansicht",
      page_title_feedback: "Feedback & Diagnose",
      page_title_intel: "Schwachstellen-Intel"
    },
    "fr-FR": {
      nav_scan: "Scan complet", nav_netsec: "Contrôle réseau", nav_audit: "Audit de code", nav_brute: "Force brute connexion",
      nav_batch: "Scan par lots", nav_history: "Historique", nav_intel: "Veille", nav_verified: "Vérifiés",
      nav_settings: "Paramètres", nav_feedback: "Retour", nav_chain: "Chaîne d'attaque", mode_scan: "Scan complet",
      mode_netsec: "Contrôle réseau", mode_loginbrute: "Force brute connexion", mode_audit: "Audit de code", mode_batch: "Scan par lots",
      theme_toggle: "Basculer thème clair/sombre", side_toggle: "Options", skip_to_main: "Aller au contenu principal", keys_btn: "Raccourcis clavier",
      keys_dialog_title: "Raccourcis clavier", keys_dialog_close: "Fermer l'aide des raccourcis", keys_start: "Démarrer l'analyse", keys_cancel: "Annuler l'analyse / fermer la fenêtre",
      keys_export: "Exporter le résultat JSON", keys_ime_note: "Les raccourcis sont ignorés pendant une composition IME.", a11y_main_nav: "Navigation principale", a11y_mode_tabs: "Modes de fonction",
      a11y_side_panel: "Panneau des options d'analyse", a11y_resize: "Redimensionner la barre latérale", a11y_progress: "Progression", a11y_clear_url: "Effacer l'URL cible",
      a11y_dir_btn: "Choisir un dossier de projet", a11y_dropzone: "Choisir des fichiers ou déposer un dossier", a11y_keys_btn: "Raccourcis clavier", a11y_preview_title: "Aperçu de la page de connexion",
      a11y_theme_btn: "Basculer thème clair/sombre", btn_start_scan: "Démarrer l'analyse", btn_netsec_start: "Démarrer le contrôle", btn_loginbrute_start: "Démarrer la force brute",
      btn_audit_start: "Démarrer l'audit", btn_batch_start: "Démarrer le scan par lots", btn_cancel_scan: "Annuler l'analyse", btn_export_json: "JSON",
      btn_export_csv: "CSV détaillé", btn_export_wide: "CSV large", btn_export_html: "Rapport interactif", btn_export_md: "Rapport MD",
      url_label: "URL cible", ns_host_label: "Domaine cible pour le contrôle réseau", lb_url_label: "URL de connexion", opt_cookie_label: "Cookie de session",
      lb_cap_field_label: "Nom du champ captcha", batch_urls_label: "Liste d'URL", toast_scan_started: "Analyse démarrée", toast_scan_cancelled: "Analyse annulée",
      toast_scan_done: "Analyse terminée", toast_scan_failed: "Échec de l'analyse", toast_export_done: "Export démarré", toast_export_failed: "Échec de l'export",
      toast_copy_ok: "Copié", toast_copy_failed: "Échec de la copie", toast_net_error: "Erreur réseau. Vérifiez le service moteur.", hint_url_required: "Saisissez une URL cible",
      hint_scan_running: "Analyse en cours, veuillez patienter", hint_engine_down: "Le service moteur ne répond pas", empty_no_result: "Aucun résultat d'analyse", empty_no_history: "Aucun historique d'analyse",
      empty_no_intel: "Aucune entrée correspondante", empty_no_chain: "Aucune donnée de chaîne d'attaque", loading_scanning: "Analyse…", loading_loading: "Chargement…",
      loading_preparing: "Préparation…", loading_skeleton: "Chargement du contenu", col_status: "Statut", col_url: "URL",
      col_level: "Niveau", col_time: "Heure", col_tech: "Technologie", col_method: "Méthode",
      col_endpoint: "Point de terminaison", col_action: "Action", sev_critical: "Critique", sev_high: "Élevé",
      sev_medium: "Moyen", sev_low: "Faible", sev_info: "Info", action_retry: "Réessayer",
      action_refresh: "Actualiser", action_close: "Fermer", action_copy: "Copier", action_cancel: "Annuler",
      action_confirm: "Confirmer", action_export: "Exporter", count_items: "{n} éléments", count_pages: "{n} pages",
      count_requests: "{n} requêtes", duration_sec: "{n} s", duration_min: "{n} min", duration_hour: "{n} h",
      page_scan: "Analyse", page_history: "Historique d'analyse", page_intel: "Veille", page_settings: "Paramètres",
      page_audit: "Audit de code", hint_batch_empty: "Collez au moins une URL", hint_batch_running: "Scan par lots en cours", hint_brute_authorized: "Confirmation d'autorisation requise",
      hint_netsec_target: "Saisissez un domaine pour démarrer", hint_audit_empty: "Choisissez des fichiers ou un dossier", msg_engine_down_html: "Le service moteur ne répond pas. Vérifiez que <code>sitelens serve</code> fonctionne.", msg_shortcut_help_html: "Appuyez sur <kbd>Esc</kbd> pour fermer la fenêtre.",
      msg_count_html: "<b>{n}</b> éléments au total",
      set_tab_look: "Apparence",
      set_tab_data: "Données",
      set_tab_engine: "Moteur",
      set_tab_about: "À propos et mises à jour",
      set_tab_legal: "Mentions légales",
      set_tab_desktop: "Bureau",
      set_search: "Rechercher un réglage",
      set_no_match: "Aucun réglage correspondant",
      set_clear_search: "Effacer la recherche",
      set_look_theme: "Mode de thème",
      set_look_light: "Clair",
      set_look_dark: "Sombre",
      set_look_auto: "Suivre le système",
      set_look_accent: "Couleur d'accent",
      set_look_font: "Taille du texte",
      set_font_sm: "Petit",
      set_font_md: "Normal",
      set_font_lg: "Grand",
      set_font_xl: "Très grand",
      set_look_lang: "Langue",
      set_look_motion: "Réduire les animations",
      set_look_motion_hint: "Désactive la parallaxe, les démos automatiques et les transitions. Le réglage système est toujours respecté.",
      set_look_skin: "Configuration d'apparence",
      set_skin_import: "Importer",
      set_skin_export: "Exporter",
      set_skin_reset: "Apparence par défaut",
      set_search_title: "Résultats de recherche",
      page_title_chain: "Vue chaîne d'attaque",
      page_title_feedback: "Retour et diagnostic",
      page_title_intel: "Bibliothèque d'intel"
    },
    "es-ES": {
      nav_scan: "Escaneo completo", nav_netsec: "Comprobación de red", nav_audit: "Auditoría de código", nav_brute: "Fuerza bruta de login",
      nav_batch: "Escaneo por lotes", nav_history: "Historial", nav_intel: "Inteligencia", nav_verified: "Verificados",
      nav_settings: "Ajustes", nav_feedback: "Comentarios", nav_chain: "Cadena de ataque", mode_scan: "Escaneo completo",
      mode_netsec: "Comprobación de red", mode_loginbrute: "Fuerza bruta de login", mode_audit: "Auditoría de código", mode_batch: "Escaneo por lotes",
      theme_toggle: "Cambiar tema claro/oscuro", side_toggle: "Opciones", skip_to_main: "Ir al contenido principal", keys_btn: "Atajos de teclado",
      keys_dialog_title: "Atajos de teclado", keys_dialog_close: "Cerrar ayuda de atajos", keys_start: "Iniciar escaneo", keys_cancel: "Cancelar escaneo / cerrar diálogo",
      keys_export: "Exportar resultado JSON", keys_ime_note: "Los atajos se ignoran mientras se compone con IME.", a11y_main_nav: "Navegación principal", a11y_mode_tabs: "Modos de función",
      a11y_side_panel: "Panel de opciones de escaneo", a11y_resize: "Ajustar ancho de la barra lateral", a11y_progress: "Progreso", a11y_clear_url: "Borrar URL objetivo",
      a11y_dir_btn: "Seleccionar carpeta del proyecto", a11y_dropzone: "Elegir archivos o soltar una carpeta", a11y_keys_btn: "Atajos de teclado", a11y_preview_title: "Vista previa de la página de inicio de sesión",
      a11y_theme_btn: "Cambiar tema claro/oscuro", btn_start_scan: "Iniciar escaneo", btn_netsec_start: "Iniciar comprobación", btn_loginbrute_start: "Iniciar fuerza bruta",
      btn_audit_start: "Iniciar auditoría", btn_batch_start: "Iniciar escaneo por lotes", btn_cancel_scan: "Cancelar escaneo", btn_export_json: "JSON",
      btn_export_csv: "CSV detallado", btn_export_wide: "CSV ancho", btn_export_html: "Informe interactivo", btn_export_md: "Informe MD",
      url_label: "URL objetivo", ns_host_label: "Dominio objetivo para la comprobación de red", lb_url_label: "URL de inicio de sesión", opt_cookie_label: "Cookie de sesión",
      lb_cap_field_label: "Nombre del campo captcha", batch_urls_label: "Lista de URL", toast_scan_started: "Escaneo iniciado", toast_scan_cancelled: "Escaneo cancelado",
      toast_scan_done: "Escaneo completado", toast_scan_failed: "Falló el escaneo", toast_export_done: "Exportación iniciada", toast_export_failed: "Falló la exportación",
      toast_copy_ok: "Copiado", toast_copy_failed: "Error al copiar", toast_net_error: "Error de red. Compruebe el servicio del motor.", hint_url_required: "Introduzca una URL objetivo",
      hint_scan_running: "Escaneo en curso, espere", hint_engine_down: "El servicio del motor no responde", empty_no_result: "Aún no hay resultados de escaneo", empty_no_history: "Aún no hay historial de escaneos",
      empty_no_intel: "No se encontraron coincidencias", empty_no_chain: "Sin datos de cadena de ataque", loading_scanning: "Escaneando…", loading_loading: "Cargando…",
      loading_preparing: "Preparando…", loading_skeleton: "Cargando contenido", col_status: "Estado", col_url: "URL",
      col_level: "Nivel", col_time: "Hora", col_tech: "Tecnología", col_method: "Método",
      col_endpoint: "Endpoint", col_action: "Acción", sev_critical: "Crítico", sev_high: "Alto",
      sev_medium: "Medio", sev_low: "Bajo", sev_info: "Info", action_retry: "Reintentar",
      action_refresh: "Actualizar", action_close: "Cerrar", action_copy: "Copiar", action_cancel: "Cancelar",
      action_confirm: "Confirmar", action_export: "Exportar", count_items: "{n} elementos", count_pages: "{n} páginas",
      count_requests: "{n} peticiones", duration_sec: "{n} s", duration_min: "{n} min", duration_hour: "{n} h",
      page_scan: "Escaneo", page_history: "Historial de escaneos", page_intel: "Biblioteca de inteligencia", page_settings: "Ajustes",
      page_audit: "Auditoría de código", hint_batch_empty: "Pegue al menos una URL", hint_batch_running: "Escaneo por lotes en curso", hint_brute_authorized: "Se requiere confirmar la autorización",
      hint_netsec_target: "Introduzca un dominio para comenzar", hint_audit_empty: "Elija archivos o una carpeta", msg_engine_down_html: "El servicio del motor no responde. Compruebe que <code>sitelens serve</code> sigue en ejecución.", msg_shortcut_help_html: "Pulse <kbd>Esc</kbd> para cerrar el diálogo.",
      msg_count_html: "<b>{n}</b> elementos en total",
      set_tab_look: "Apariencia",
      set_tab_data: "Datos",
      set_tab_engine: "Motor",
      set_tab_about: "Acerca de y actualizaciones",
      set_tab_legal: "Términos y licencias",
      set_tab_desktop: "Escritorio",
      set_search: "Buscar ajustes",
      set_no_match: "No hay ajustes coincidentes",
      set_clear_search: "Limpiar búsqueda",
      set_look_theme: "Modo de tema",
      set_look_light: "Claro",
      set_look_dark: "Oscuro",
      set_look_auto: "Seguir el sistema",
      set_look_accent: "Color de acento",
      set_look_font: "Tamaño de letra",
      set_font_sm: "Pequeño",
      set_font_md: "Normal",
      set_font_lg: "Grande",
      set_font_xl: "Muy grande",
      set_look_lang: "Idioma",
      set_look_motion: "Reducir animaciones",
      set_look_motion_hint: "Desactiva el parallax, las demos automáticas y las transiciones. Siempre respeta la preferencia del sistema.",
      set_look_skin: "Configuración de apariencia",
      set_skin_import: "Importar",
      set_skin_export: "Exportar",
      set_skin_reset: "Apariencia predeterminada",
      set_search_title: "Resultados de la búsqueda",
      page_title_chain: "Vista de cadena de ataque",
      page_title_feedback: "Comentarios y diagnóstico",
      page_title_intel: "Biblioteca de inteligencia"
    },
    "ru-RU": {
      nav_scan: "Полное сканирование", nav_netsec: "Проверка сети", nav_audit: "Аудит кода", nav_brute: "Перебор логинов",
      nav_batch: "Пакетное сканирование", nav_history: "История", nav_intel: "База уязвимостей", nav_verified: "Подтверждённые",
      nav_settings: "Настройки", nav_feedback: "Обратная связь", nav_chain: "Цепочка атаки", mode_scan: "Полное сканирование",
      mode_netsec: "Проверка сети", mode_loginbrute: "Перебор логинов", mode_audit: "Аудит кода", mode_batch: "Пакетное сканирование",
      theme_toggle: "Переключить светлую/тёмную тему", side_toggle: "Настройки", skip_to_main: "Перейти к основному содержимому", keys_btn: "Горячие клавиши",
      keys_dialog_title: "Горячие клавиши", keys_dialog_close: "Закрыть справку по клавишам", keys_start: "Начать сканирование", keys_cancel: "Отменить сканирование / закрыть окно",
      keys_export: "Экспорт результата JSON", keys_ime_note: "Во время ввода через IME сочетания клавиш отключены.", a11y_main_nav: "Основная навигация", a11y_mode_tabs: "Режимы",
      a11y_side_panel: "Панель параметров сканирования", a11y_resize: "Изменить ширину боковой панели", a11y_progress: "Прогресс", a11y_clear_url: "Очистить целевой URL",
      a11y_dir_btn: "Выбрать папку проекта", a11y_dropzone: "Выбрать файлы или перетащить папку", a11y_keys_btn: "Горячие клавиши", a11y_preview_title: "Предпросмотр страницы входа",
      a11y_theme_btn: "Переключить светлую/тёмную тему", btn_start_scan: "Начать сканирование", btn_netsec_start: "Начать проверку", btn_loginbrute_start: "Начать перебор",
      btn_audit_start: "Начать аудит", btn_batch_start: "Начать пакетное сканирование", btn_cancel_scan: "Отменить сканирование", btn_export_json: "JSON",
      btn_export_csv: "Подробный CSV", btn_export_wide: "Широкий CSV", btn_export_html: "Интерактивный отчёт", btn_export_md: "Отчёт MD",
      url_label: "Целевой URL", ns_host_label: "Целевой домен для проверки сети", lb_url_label: "URL страницы входа", opt_cookie_label: "Cookie сессии",
      lb_cap_field_label: "Имя поля капчи", batch_urls_label: "Список URL для пакетного сканирования", toast_scan_started: "Сканирование начато", toast_scan_cancelled: "Сканирование отменено",
      toast_scan_done: "Сканирование завершено", toast_scan_failed: "Ошибка сканирования", toast_export_done: "Экспорт начат", toast_export_failed: "Ошибка экспорта",
      toast_copy_ok: "Скопировано", toast_copy_failed: "Не удалось скопировать", toast_net_error: "Ошибка сети. Проверьте службу движка.", hint_url_required: "Введите целевой URL",
      hint_scan_running: "Идёт сканирование, подождите", hint_engine_down: "Служба движка не отвечает", empty_no_result: "Результатов сканирования пока нет", empty_no_history: "История сканирований пуста",
      empty_no_intel: "Совпадений не найдено", empty_no_chain: "Нет данных о цепочке атаки", loading_scanning: "Сканирование…", loading_loading: "Загрузка…",
      loading_preparing: "Подготовка…", loading_skeleton: "Загрузка содержимого", col_status: "Статус", col_url: "URL",
      col_level: "Уровень", col_time: "Время", col_tech: "Технология", col_method: "Метод",
      col_endpoint: "Конечная точка", col_action: "Действие", sev_critical: "Критический", sev_high: "Высокий",
      sev_medium: "Средний", sev_low: "Низкий", sev_info: "Инфо", action_retry: "Повторить",
      action_refresh: "Обновить", action_close: "Закрыть", action_copy: "Копировать", action_cancel: "Отмена",
      action_confirm: "Подтвердить", action_export: "Экспорт", count_items: "{n} зап.", count_pages: "{n} стр.",
      count_requests: "{n} запросов", duration_sec: "{n} с", duration_min: "{n} мин", duration_hour: "{n} ч",
      page_scan: "Сканирование", page_history: "История сканирований", page_intel: "База уязвимостей", page_settings: "Настройки",
      page_audit: "Аудит кода", hint_batch_empty: "Вставьте хотя бы один URL", hint_batch_running: "Идёт пакетное сканирование", hint_brute_authorized: "Требуется подтверждение разрешения",
      hint_netsec_target: "Введите домен, чтобы начать", hint_audit_empty: "Выберите файлы или папку", msg_engine_down_html: "Служба движка не отвечает. Проверьте, что <code>sitelens serve</code> запущен.", msg_shortcut_help_html: "Нажмите <kbd>Esc</kbd>, чтобы закрыть окно.",
      msg_count_html: "Всего <b>{n}</b> зап.",
      set_tab_look: "Внешний вид",
      set_tab_data: "Данные",
      set_tab_engine: "Движок",
      set_tab_about: "О программе и обновления",
      set_tab_legal: "Правовая информация",
      set_tab_desktop: "Полная версия",
      set_search: "Поиск настроек",
      set_no_match: "Подходящих настроек нет",
      set_clear_search: "Очистить поиск",
      set_look_theme: "Режим темы",
      set_look_light: "Светлая",
      set_look_dark: "Тёмная",
      set_look_auto: "Как в системе",
      set_look_accent: "Цвет акцента",
      set_look_font: "Размер шрифта",
      set_font_sm: "Мелкий",
      set_font_md: "Обычный",
      set_font_lg: "Крупный",
      set_font_xl: "Очень крупный",
      set_look_lang: "Язык",
      set_look_motion: "Уменьшить анимацию",
      set_look_motion_hint: "Отключает параллакс, автодемонстрацию и переходы между страницами. Системная настройка учитывается всегда.",
      set_look_skin: "Конфигурация внешнего вида",
      set_skin_import: "Импорт",
      set_skin_export: "Экспорт",
      set_skin_reset: "Вид по умолчанию",
      set_search_title: "Результаты поиска",
      page_title_chain: "Просмотр цепочки атаки",
      page_title_feedback: "Обратная связь и диагностика",
      page_title_intel: "База уязвимостей"
    }
  };

  var currentLang = DEFAULT_LANG;

  function normalize(lang) {
    var l = String(lang || "").trim();
    if (!l) return DEFAULT_LANG;
    for (var i = 0; i < SUPPORTED.length; i++) {
      if (SUPPORTED[i].toLowerCase() === l.toLowerCase()) return SUPPORTED[i];
    }
    // 短码与地区变体（zh-Hans / zh-TW / en-GB / ja / jp / de-AT / fr-CA / es-419 / ru …）
    // 一律归到受支持的语言之一；未知语言回退缺省 zh-CN。
    var primary = l.toLowerCase().split(/[-_]/)[0];
    if (Object.prototype.hasOwnProperty.call(LANG_ALIASES, primary)) return LANG_ALIASES[primary];
    return DEFAULT_LANG;
  }

  /* langs()：设置页语言选项的数据来源（顺序 = SUPPORTED 顺序；名称用本地语自称） */
  function langs() {
    return SUPPORTED.map(function (code) {
      return { code: code, name: LANG_NAMES[code] || code };
    });
  }

  function setLang(lang) {
    var next = normalize(lang);
    if (!DICTS[next]) return false;
    currentLang = next;
    // a11y：语言切换必须同步 <html lang>（屏幕阅读器按该属性选发音/断词规则；
    // docs/i18n-5.2.md §3.4 列为 FE-07 第一批必改项）。Node 环境无 document 时跳过。
    if (typeof document !== "undefined" && document.documentElement) {
      document.documentElement.setAttribute("lang", currentLang);
    }
    return true;
  }

  function getLang() {
    return currentLang;
  }

  /* ---------------- 取词 / 插值 / HTML 白名单 ---------------- */
  // data-i18n-html 只认这里的键：文案表本身不能成为 HTML 注入面。
  // 新增带标记的文案必须先加白名单并补测试（scripts/i18n.test.mjs）。
  var HTML_KEYS = {
    msg_engine_down_html: 1,
    msg_shortcut_help_html: 1,
    msg_count_html: 1
  };

  function escapeHTML(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  // 具名占位符 {name}：缺变量时保留占位符（让缺陷可见，而不是静默变空）；
  // forHtml=true 时插值值先转义（HTML 白名单文案专用）。
  function interpolate(text, vars, forHtml) {
    if (text == null) return text;
    if (!vars || typeof vars !== "object") return String(text);
    return String(text).replace(/\{([a-zA-Z0-9_]+)\}/g, function (m, name) {
      if (!Object.prototype.hasOwnProperty.call(vars, name)) return m;
      var v = vars[name];
      if (v == null) return m;
      v = String(v);
      return forHtml ? escapeHTML(v) : v;
    });
  }

  function lookup(key) {
    if (key == null) return null;
    var k = String(key);
    var d = DICTS[currentLang];
    if (d && Object.prototype.hasOwnProperty.call(d, k) && d[k]) return d[k];
    var base = DICTS[DEFAULT_LANG];
    if (base && Object.prototype.hasOwnProperty.call(base, k) && base[k]) return base[k];
    return null;
  }

  // t(key[, fallback][, vars])
  //   - 第二个参数传对象即视为 vars（兼容旧的 t(key, fallback) 调用）
  //   - 返回 null 表示"没有这条文案"（不把键名漏到界面），缺键回退 zh-CN → fallback
  function t(key, fallback, vars) {
    if (fallback && typeof fallback === "object") { vars = fallback; fallback = null; }
    var raw = lookup(key);
    if (raw == null) {
      if (fallback == null) return null;
      return interpolate(String(fallback), vars, false);
    }
    return interpolate(raw, vars, false);
  }

  function isHtmlKey(key) {
    return !!(key != null && HTML_KEYS[String(key)]);
  }

  // html(key[, vars][, fallback])：仅白名单键返回 HTML 串（插值值已转义），否则 null。
  // 调用方/apply 对非白名单键必须退化为 textContent（安全默认）。
  function html(key, vars, fallback) {
    if (!isHtmlKey(key)) return null;
    var raw = lookup(key);
    if (raw == null) {
      if (fallback == null) return null;
      return interpolate(String(fallback), vars, true);
    }
    return interpolate(raw, vars, true);
  }

  // 读取元素上的 data-i18n-vars='{"n":3}'（JSON；非法/非对象按无变量处理）
  function varsOf(el) {
    var raw = el.getAttribute("data-i18n-vars");
    if (!raw) return null;
    try {
      var v = JSON.parse(raw);
      return v && typeof v === "object" ? v : null;
    } catch (e) {
      return null;
    }
  }

  function applyText(el, key, vars) {
    var v = t(key, vars);
    if (v == null) return 0;
    el.textContent = v;
    return 1;
  }

  function applyHTML(el, key, vars) {
    var v = html(key, vars);
    if (v == null) return applyText(el, key, vars); // 非白名单键退化为纯文本
    el.innerHTML = v;
    return 1;
  }

  function applyAttr(el, attr, key, vars) {
    var v = t(key, vars);
    if (v == null) return 0;
    el.setAttribute(attr, v);
    return 1;
  }

  // apply(root)：root 缺省为 document；返回替换次数（便于测试/断言）。
  // 支持 [data-i18n] / [data-i18n-html]（白名单）/ [data-i18n-aria-label]
  // / [data-i18n-title] / [data-i18n-placeholder]；元素可带 data-i18n-vars。
  function apply(root) {
    var doc = root || (typeof document !== "undefined" ? document : null);
    if (!doc || typeof doc.querySelectorAll !== "function") return 0;
    var n = 0, nodes, i, el;
    nodes = doc.querySelectorAll("[data-i18n]");
    for (i = 0; i < nodes.length; i++) {
      el = nodes[i];
      n += applyText(el, el.getAttribute("data-i18n"), varsOf(el));
    }
    nodes = doc.querySelectorAll("[data-i18n-html]");
    for (i = 0; i < nodes.length; i++) {
      el = nodes[i];
      n += applyHTML(el, el.getAttribute("data-i18n-html"), varsOf(el));
    }
    nodes = doc.querySelectorAll("[data-i18n-aria-label]");
    for (i = 0; i < nodes.length; i++) {
      el = nodes[i];
      n += applyAttr(el, "aria-label", el.getAttribute("data-i18n-aria-label"), varsOf(el));
    }
    nodes = doc.querySelectorAll("[data-i18n-title]");
    for (i = 0; i < nodes.length; i++) {
      el = nodes[i];
      n += applyAttr(el, "title", el.getAttribute("data-i18n-title"), varsOf(el));
    }
    nodes = doc.querySelectorAll("[data-i18n-placeholder]");
    for (i = 0; i < nodes.length; i++) {
      el = nodes[i];
      n += applyAttr(el, "placeholder", el.getAttribute("data-i18n-placeholder"), varsOf(el));
    }
    return n;
  }

  return {
    version: "5.3.5",
    defaultLang: DEFAULT_LANG,
    supported: SUPPORTED.slice(),
    names: LANG_NAMES,
    langs: langs,
    dicts: DICTS,
    htmlKeys: Object.keys(HTML_KEYS),
    t: t,
    html: html,
    isHtmlKey: isHtmlKey,
    interpolate: interpolate,
    escapeHTML: escapeHTML,
    apply: apply,
    setLang: setLang,
    getLang: getLang,
    normalize: normalize
  };
});
