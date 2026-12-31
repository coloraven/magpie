package redact

import (
	"strconv"
	"strings"
	"unicode"

	"github.com/yetone/magpie/internal/lazyre"
)

// shortNames are the Chinese labels short placeholders use by kind (#12012).
// A kind not named here keeps its lower-cased English kind, so user rules and
// rule packs get short placeholders too.
var shortNames = map[string]string{
	"PERSON":      "姓名",
	"PHONE":       "手机号",
	"EMAIL":       "邮箱",
	"ID_CARD":     "身份证",
	"BANK_CARD":   "银行卡",
	"CARD":        "银行卡",
	"CREDIT_CARD": "银行卡",
	"ADDRESS":     "地址",
	"HOME":        "住址",
	"PASSWORD":    "密码",
	"PASSPHRASE":  "密码",
	"SECRET":      "密钥",
	"API_KEY":     "密钥",
	"PRIVATE_KEY": "私钥",
	"TOKEN":       "令牌",
	"ACCESS_KEY":  "密钥",
	"WALLET_KEY":  "钱包密钥",
	"SEED_PHRASE": "助记词",
	"USERNAME":    "用户名",
	"HOSTNAME":    "主机名",
	"ACCOUNT":     "账号",
	"IP":          "IP",
	"MAC":         "MAC",
	"BIRTHDAY":    "生日",
	"SSN":         "社保号",
	"PASSPORT":    "护照",
	"IBAN":        "银行账号",
	"SERIAL":      "序列号",
	"USCC":        "信用代码",
	"BUCKET":      "存储桶",
	"COLUMN":      "列",
	"TERM":        "词",
}

// shortBodyRe finds the body of a short placeholder: a type label followed by
// its number. Restore only puts one back when the exact {{labelN}} was issued
// by this magpie, and only with its braces, so ordinary text like 姓名1 is
// never mistaken for one.
var shortBodyRe = lazyre.New(`[\p{Han}A-Za-z][\p{Han}A-Za-z0-9_]*[0-9]+`)

// shortOf and shortCount are guarded by mu, beside values.
var (
	shortOf    = map[string]string{} // value → {{labelN}}
	shortCount = map[string]int{}    // label → highest number handed out
)

func shortLabel(kind string) string {
	if name, ok := shortNames[kind]; ok {
		return name
	}
	return strings.ToLower(kind)
}

// shortActive says this magpie has handed out any short placeholder: restore,
// braceTail and mayPlace do no extra work until it has.
func shortActive() bool {
	mu.RLock()
	n := len(shortCount)
	mu.RUnlock()
	return n > 0
}

// shortName is the {{labelN}} placeholder for v, numbered by kind in order
// of first appearance and stable for v while it stays in memory.
func shortName(kind, v string) string {
	label := shortLabel(kind)
	mu.Lock()
	defer mu.Unlock()
	if p, ok := shortOf[v]; ok {
		return p
	}
	n := shortCount[label] + 1
	shortCount[label] = n
	p := "{{" + label + strconv.Itoa(n) + "}}"
	shortOf[v] = p
	return p
}

// shortPlaceholder is placeholder for the short format: remember v under
// its numbered placeholder so replies bring it back.
func shortPlaceholder(kind, v string) string {
	p := shortName(kind, v)
	mu.Lock()
	if _, ok := values[p]; !ok {
		makeRoom()
		v = strings.Clone(v)
		values[p] = v
		kinds[kind] = true
		addKnown(p, v)
	}
	touch(p)
	mu.Unlock()
	return p
}

// shortPreviewPut names values as shortPlaceholder would, using its own
// counter so a preview never takes a number out of a real request's sequence.
func shortPreviewPut() func(kind, v string) string {
	seen := map[string]string{}
	counts := map[string]int{}
	return func(kind, v string) string {
		if p, ok := seen[v]; ok {
			return p
		}
		mu.RLock()
		p, ok := shortOf[v]
		mu.RUnlock()
		if ok {
			seen[v] = p
			return p
		}
		label := shortLabel(kind)
		n := counts[label] + 1
		counts[label] = n
		p = "{{" + label + strconv.Itoa(n) + "}}"
		seen[v] = p
		return p
	}
}

// shortBodyPrefix says body may be the start of a short placeholder's body,
// for holding a placeholder cut across two pieces of a stream.
func shortBodyPrefix(body string) bool {
	if !shortActive() {
		return false
	}
	for _, r := range body {
		if r == ' ' || r == '\t' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		return false
	}
	return true
}

// clearShort drops a short placeholder whose value was evicted from values.
// Called with mu held.
func clearShort(p string) {
	for v, sp := range shortOf {
		if sp == p {
			delete(shortOf, v)
		}
	}
}
