package redact

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// ColumnRule is one per-column choice for structured data (#12011). Format
// is "markdown", "csv", "tsv" or "json" ("" for any); Column is a header
// name or 1-based column number; Action is ColumnMask or ColumnKeep.
type ColumnRule struct {
	Format string `json:"format,omitempty"`
	Column string `json:"column,omitempty"`
	Action string `json:"action,omitempty"`
}

const (
	ColumnMask = "mask"
	ColumnKeep = "keep"
	ByColumn   = "column"
)

type columnCell struct{ start, end int }

type columnBlock struct {
	format string
	header []string
	rows   [][]columnCell
	start  int
	end    int
}

type lineSpan struct {
	start, end int
	text       string
}

func linesOf(s string) []lineSpan {
	var out []lineSpan
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], '\n')
		if j < 0 {
			j = len(s)
		} else {
			j += i
		}
		end := j
		if end > i && s[end-1] == '\r' {
			end--
		}
		out = append(out, lineSpan{i, end, s[i:end]})
		i = j + 1
	}
	return out
}

// columnAction is the last rule that names a column, so a later rule can
// narrow an earlier one; "" leaves the column to the usual rules and model.
func columnAction(rules []ColumnRule, format, name string, idx int) string {
	action := ""
	for _, r := range rules {
		if r.Format != "" && r.Format != format {
			continue
		}
		col := strings.TrimSpace(r.Column)
		if !strings.EqualFold(col, strings.TrimSpace(name)) && col != strconv.Itoa(idx+1) {
			continue
		}
		action = strings.ToLower(strings.TrimSpace(r.Action))
	}
	if action != ColumnMask && action != ColumnKeep {
		return ""
	}
	return action
}

func columnKind(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.Contains(n, "姓名"), strings.Contains(n, "名字"), strings.Contains(n, "联系人"), strings.Contains(n, "name"), strings.Contains(n, "person"):
		return "PERSON"
	case strings.Contains(n, "手机"), strings.Contains(n, "电话"), strings.Contains(n, "phone"), strings.Contains(n, "mobile"), strings.Contains(n, "tel"):
		return "PHONE"
	case strings.Contains(n, "邮箱"), strings.Contains(n, "邮件"), strings.Contains(n, "email"):
		return "EMAIL"
	case strings.Contains(n, "身份证"), strings.Contains(n, "id_card"), strings.Contains(n, "idcard"):
		return "ID_CARD"
	case strings.Contains(n, "银行卡"), strings.Contains(n, "卡号"), strings.Contains(n, "card"):
		return "BANK_CARD"
	case strings.Contains(n, "密码"), strings.Contains(n, "password"), strings.Contains(n, "passwd"):
		return "PASSWORD"
	case strings.Contains(n, "密钥"), strings.Contains(n, "令牌"), strings.Contains(n, "secret"), strings.Contains(n, "token"), strings.Contains(n, "api_key"):
		return "SECRET"
	case strings.Contains(n, "地址"), strings.Contains(n, "住址"), strings.Contains(n, "address"):
		return "ADDRESS"
	case strings.Contains(n, "账号"), strings.Contains(n, "用户"), strings.Contains(n, "username"), strings.Contains(n, "account"):
		return "USERNAME"
	case strings.Contains(n, "生日"), strings.Contains(n, "出生"), strings.Contains(n, "birthday"):
		return "BIRTHDAY"
	case strings.Contains(n, "护照"), strings.Contains(n, "passport"):
		return "PASSPORT"
	default:
		return "COLUMN"
	}
}

// columnsPass finds structured blocks in s, applies column rules and returns
// the text with "mask" columns replaced, the byte ranges "keep" columns
// protect, the hits to report, and whether any column rule applied (which
// excludes s from the local model).
func columnsPass(s string, o Options, put func(kind, v string) string) (string, [][2]int, []Hit, bool) {
	if len(o.Columns) == 0 {
		return s, nil, nil, false
	}
	ls := linesOf(s)
	type edit struct {
		start, end int
		ph         string
	}
	var edits []edit
	var keeps [][2]int
	var hits []Hit
	handled := false
	for i := 0; i < len(ls); {
		b, ok := markdownBlock(s, ls, i)
		if !ok {
			b, ok = csvBlock(s, ls, i)
		}
		if !ok {
			b, ok = jsonArrayBlock(s, ls, i)
		}
		if !ok {
			i++
			continue
		}
		last := i
		for last+1 < len(ls) && ls[last+1].start < b.end {
			last++
		}
		i = last + 1
		actions := make([]string, len(b.header))
		for c, name := range b.header {
			actions[c] = columnAction(o.Columns, b.format, name, c)
		}
		blockHandled := false
		for _, act := range actions {
			if act != "" {
				blockHandled = true
			}
		}
		if !blockHandled {
			continue
		}
		handled = true
		for _, row := range b.rows {
			for c, cell := range row {
				if cell.start >= cell.end || c >= len(actions) {
					continue
				}
				v := s[cell.start:cell.end]
				switch actions[c] {
				case ColumnMask:
					kind := columnKind(b.header[c])
					ph := put(kind, v)
					edits = append(edits, edit{cell.start, cell.end, ph})
					h := Hit{Kind: kind, By: ByColumn, Placeholder: ph}
					h.Head, h.Len = Hint(kind, v)
					hits = append(hits, h)
				case ColumnKeep:
					keeps = append(keeps, [2]int{cell.start, cell.end})
				}
			}
		}
	}
	if len(edits) == 0 {
		return s, keeps, hits, handled
	}
	slices.SortFunc(edits, func(a, b edit) int { return b.start - a.start })
	// Edits are from late to early, so earlier offsets still hold.
	out := s
	for _, e := range edits {
		out = out[:e.start] + e.ph + out[e.end:]
	}
	slices.SortFunc(keeps, func(a, b [2]int) int { return a[0] - b[0] })
	// Shift protected ranges over the edits made before them.
	shifted := make([][2]int, 0, len(keeps))
	for _, r := range keeps {
		shift, drop := 0, false
		for _, e := range edits {
			if e.end <= r[0] {
				shift += len(e.ph) - (e.end - e.start)
			} else if e.start < r[1] {
				drop = true
				break
			}
		}
		if !drop {
			shifted = append(shifted, [2]int{r[0] + shift, r[1] + shift})
		}
	}
	return out, shifted, hits, handled
}

// withColumns runs the structured column pre-pass before the local model is
// asked about s, and remembers which text it handled and what it kept.
func (o Options) withColumns(s string, put func(kind, v string) string) (string, Options, []Hit) {
	out, keep, hits, handled := columnsPass(s, o, put)
	if !handled {
		return s, o, hits
	}
	if o.noModel == nil {
		o.noModel = map[string]bool{}
	}
	o.noModel[s], o.noModel[out] = true, true
	if len(keep) > 0 {
		if o.columnKeep == nil {
			o.columnKeep = map[string][][2]int{}
		}
		o.columnKeep[out] = keep
	}
	return out, o, hits
}

func trimCell(s string, a, b int) columnCell {
	for a < b && (s[a] == ' ' || s[a] == '\t') {
		a++
	}
	for b > a && (s[b-1] == ' ' || s[b-1] == '\t' || s[b-1] == '\r') {
		b--
	}
	return columnCell{a, b}
}

func mdSeparator(cells []string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, c := range cells {
		c = strings.TrimSpace(c)
		if len(c) < 3 || !strings.Contains(c, "-") {
			return false
		}
		for _, r := range c {
			if r != '-' && r != ':' {
				return false
			}
		}
	}
	return true
}

func mdCells(s string, l lineSpan) ([]columnCell, []string) {
	t := strings.TrimSpace(l.text)
	if !strings.HasPrefix(t, "|") || !strings.HasSuffix(t, "|") || len(t) < 2 {
		return nil, nil
	}
	base := l.start + strings.Index(l.text, "|")
	var cells []columnCell
	var names []string
	i := base + 1
	for {
		j := strings.IndexByte(s[i:l.end], '|')
		if j < 0 {
			break
		}
		j += i
		c := trimCell(s, i, j)
		cells = append(cells, c)
		names = append(names, strings.TrimSpace(s[c.start:c.end]))
		i = j + 1
	}
	return cells, names
}

func markdownBlock(s string, ls []lineSpan, at int) (columnBlock, bool) {
	cells, header := mdCells(s, ls[at])
	if len(cells) < 2 || at+1 >= len(ls) {
		return columnBlock{}, false
	}
	sep, sepNames := mdCells(s, ls[at+1])
	if !mdSeparator(sepNames) || len(sep) != len(cells) {
		return columnBlock{}, false
	}
	b := columnBlock{format: "markdown", header: header, start: ls[at].start, end: ls[at].end}
	for j := at + 2; j < len(ls); j++ {
		row, _ := mdCells(s, ls[j])
		if len(row) != len(cells) {
			break
		}
		b.rows = append(b.rows, row)
		b.end = ls[j].end
	}
	if len(b.rows) == 0 {
		return columnBlock{}, false
	}
	return b, true
}

// csvCells reads one delimited line, respecting quoted fields, and returns
// each value's span without the surrounding quotes.
func csvCells(s string, l lineSpan, delim byte) ([]columnCell, []string) {
	var cells []columnCell
	var names []string
	i := l.start
	quoted := false
	start := i
	for j := l.start; j <= l.end; j++ {
		if j < l.end {
			c := s[j]
			if c == '"' {
				quoted = !quoted
				continue
			}
			if c != delim || quoted {
				continue
			}
		}
		if quoted {
			return nil, nil
		}
		a, z := start, j
		if z > a && s[a] == '"' && s[z-1] == '"' {
			a++
			z--
		}
		c := trimCell(s, a, z)
		cells = append(cells, c)
		names = append(names, strings.TrimSpace(s[c.start:c.end]))
		start = j + 1
	}
	return cells, names
}

func csvBlock(s string, ls []lineSpan, at int) (columnBlock, bool) {
	delim := byte(0)
	header, names := csvCells(s, ls[at], ',')
	if len(header) >= 2 {
		delim = ','
	} else {
		header, names = csvCells(s, ls[at], '\t')
		if len(header) >= 2 {
			delim = '\t'
		}
	}
	if delim == 0 {
		return columnBlock{}, false
	}
	for _, name := range names {
		if name == "" || len(name) > 40 {
			return columnBlock{}, false
		}
	}
	b := columnBlock{format: "csv", header: names, start: ls[at].start, end: ls[at].end}
	if delim == '\t' {
		b.format = "tsv"
	}
	for j := at + 1; j < len(ls); j++ {
		row, _ := csvCells(s, ls[j], delim)
		if len(row) != len(header) {
			break
		}
		b.rows = append(b.rows, row)
		b.end = ls[j].end
	}
	if len(b.rows) == 0 {
		return columnBlock{}, false
	}
	return b, true
}

// jsonArrayBlock reads a JSON array of objects in text (including a
// stringified JSON array inside a message or tool result) as a table whose
// columns are the objects' keys.
func jsonArrayBlock(s string, ls []lineSpan, at int) (columnBlock, bool) {
	l := ls[at]
	i := strings.IndexByte(l.text, '[')
	if i < 0 {
		return columnBlock{}, false
	}
	start := l.start + i
	close := scanJSONContainer(s, start)
	if close < 0 {
		return columnBlock{}, false
	}
	raw := s[start:close]
	if !json.Valid([]byte(raw)) {
		return columnBlock{}, false
	}
	header, rows := jsonObjects(s, start, close)
	if len(header) < 1 || len(rows) < 2 {
		return columnBlock{}, false
	}
	return columnBlock{format: "json", header: header, rows: rows, start: start, end: close}, true
}

// scanJSONContainer finds the "]" that closes the array starting at s[i] == '['.
func scanJSONContainer(s string, i int) int {
	depth, quoted, esc := 0, false, false
	for ; i < len(s); i++ {
		c := s[i]
		if quoted {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case '[', '{':
			depth++
		case ']', '}':
			depth--
			if depth == 0 && c == ']' {
				return i + 1
			}
			if depth < 0 {
				return -1
			}
		}
	}
	return -1
}

func scanJSONString(s string, i, end int) int {
	for ; i < end; i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func skipJSONSpace(s string, i, end int) int {
	for i < end && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

// jsonObjects returns the keys shared by every object in the array and each
// object's value spans, in s's coordinates. A value span is the text inside
// a JSON string or the raw number/bool/null token, so replacing it keeps the
// JSON parseable.
func jsonObjects(s string, start, end int) ([]string, [][]columnCell) {
	i := skipJSONSpace(s, start+1, end)
	var header []string
	var rows [][]columnCell
	for {
		if i >= end || s[i] != '{' {
			return nil, nil
		}
		i = skipJSONSpace(s, i+1, end)
		var names []string
		var cells []columnCell
		for {
			if i >= end || s[i] != '"' {
				return nil, nil
			}
			kz := scanJSONString(s, i+1, end)
			if kz < 0 {
				return nil, nil
			}
			name := s[i+1 : kz]
			i = skipJSONSpace(s, kz+1, end)
			if i >= end || s[i] != ':' {
				return nil, nil
			}
			i = skipJSONSpace(s, i+1, end)
			if i >= end {
				return nil, nil
			}
			var cell columnCell
			if s[i] == '"' {
				z := scanJSONString(s, i+1, end)
				if z < 0 {
					return nil, nil
				}
				cell = columnCell{i + 1, z}
				i = z + 1
			} else if s[i] == '{' || s[i] == '[' {
				return nil, nil // only scalar columns are table cells
			} else {
				a := i
				for i < end && s[i] != ',' && s[i] != '}' && s[i] != '\n' && s[i] != '\r' {
					i++
				}
				cell = trimCell(s, a, i)
			}
			names = append(names, name)
			cells = append(cells, cell)
			i = skipJSONSpace(s, i, end)
			if i >= end {
				return nil, nil
			}
			if s[i] == ',' {
				i = skipJSONSpace(s, i+1, end)
				continue
			}
			if s[i] == '}' {
				i++
				break
			}
			return nil, nil
		}
		if header == nil {
			header = names
		} else if !slices.Equal(header, names) {
			return nil, nil
		}
		rows = append(rows, cells)
		i = skipJSONSpace(s, i, end)
		if i >= end {
			break
		}
		if s[i] == ',' {
			i = skipJSONSpace(s, i+1, end)
			continue
		}
		if s[i] == ']' {
			break
		}
		return nil, nil
	}
	return header, rows
}
