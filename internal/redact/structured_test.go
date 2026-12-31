package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestColumnsMarkdownMaskKeepAndSkipModel(t *testing.T) {
	Forget()
	asked := 0
	o := Options{
		Secrets: true, Personal: true, ShortPlaceholders: true,
		Columns: []ColumnRule{
			{Format: "markdown", Column: "姓名", Action: ColumnMask},
			{Format: "markdown", Column: "订单号", Action: ColumnKeep},
		},
		Model: func(ts []string) [][]Found { asked += len(ts); return make([][]Found, len(ts)) },
	}
	in := "| 姓名 | 手机号 | 订单号 |\n| --- | --- | --- |\n| 张三 | 13800138000 | ORD-1001 |\n| 李四 | 13900139000 | ORD-1002 |"
	out, _ := Mask(in, o)
	if asked != 0 {
		t.Fatalf("local model was asked about a structured text %d times", asked)
	}
	for _, want := range []string{"{{姓名1}}", "{{姓名2}}", "{{手机号1}}", "ORD-1001", "ORD-1002"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
	if strings.Count(out, "|") != strings.Count(in, "|") {
		t.Fatalf("Markdown table structure broke: %q", out)
	}
	if got := Restore(out, false); got != in {
		t.Fatalf("put back %q, want %q", got, in)
	}
	// A text with no handled block still goes to the local model.
	Mask("普通的一段话", o)
	if asked != 1 {
		t.Fatalf("local model asked %d times for unhandled text, want 1", asked)
	}
}

func TestColumnsCSVByNumberAndQuotedCells(t *testing.T) {
	Forget()
	o := Options{
		Secrets: true, Personal: true, ShortPlaceholders: true,
		Columns: []ColumnRule{
			{Format: "csv", Column: "1", Action: ColumnMask},
			{Format: "csv", Column: "3", Action: ColumnKeep},
		},
	}
	in := "姓名,手机号,订单号\n\"张三\",13800138000,ORD-1001\n\"李四\",13900139000,ORD-1002"
	out, _ := Mask(in, o)
	if !strings.Contains(out, "{{姓名1}}") || !strings.Contains(out, "{{姓名2}}") {
		t.Fatalf("first column not masked: %q", out)
	}
	if !strings.Contains(out, "ORD-1001") || !strings.Contains(out, "ORD-1002") {
		t.Fatalf("third column not kept: %q", out)
	}
	if got := Restore(out, false); got != in {
		t.Fatalf("put back %q, want %q", got, in)
	}
}

func TestColumnsJSONArrayStaysValidJSON(t *testing.T) {
	Forget()
	asked := 0
	o := Options{
		Secrets: true, Personal: true, ShortPlaceholders: true,
		Columns: []ColumnRule{
			{Format: "json", Column: "姓名", Action: ColumnMask},
			{Format: "json", Column: "订单号", Action: ColumnKeep},
		},
		Model: func(ts []string) [][]Found { asked += len(ts); return make([][]Found, len(ts)) },
	}
	in := `[{"姓名":"张三","手机号":"13800138000","订单号":"ORD-1001"},{"姓名":"李四","手机号":"13900139000","订单号":"ORD-1002"}]`
	out, _ := Mask(in, o)
	if asked != 0 {
		t.Fatalf("local model was asked about a JSON table %d times", asked)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("masked JSON is not valid: %q", out)
	}
	if !strings.Contains(out, `{{姓名1}}`) || !strings.Contains(out, `{{姓名2}}`) || !strings.Contains(out, `"订单号":"ORD-1001"`) {
		t.Fatalf("columns not applied: %q", out)
	}
	if got := Restore(out, false); got != in {
		t.Fatalf("put back %q, want %q", got, in)
	}
}

func TestColumnsMaskJSONBodySkipsModel(t *testing.T) {
	Forget()
	asked := 0
	o := Options{
		Secrets: true, Personal: true, ShortPlaceholders: true,
		Columns: []ColumnRule{
			{Column: "姓名", Action: ColumnMask},
			{Column: "订单号", Action: ColumnKeep},
		},
		Model: func(ts []string) [][]Found { asked += len(ts); return make([][]Found, len(ts)) },
	}
	table := "姓名,手机号,订单号\n张三,13800138000,ORD-1001\n李四,13900139000,ORD-1002"
	body, err := json.Marshal(map[string]any{"messages": []any{map[string]any{"role": "user", "content": table}}})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := MaskJSON(body, o)
	if asked != 0 {
		t.Fatalf("local model was asked %d times: %q", asked, out)
	}
	if !json.Valid(out) {
		t.Fatalf("body is no longer JSON: %q", out)
	}
	s := string(out)
	if !strings.Contains(s, "{{姓名1}}") || !strings.Contains(s, "ORD-1001") {
		t.Fatalf("columns not applied in body: %q", s)
	}
	if got := Restore(s, false); got != string(body) {
		t.Fatalf("put back %q, want %q", got, string(body))
	}
}

func TestColumnsPreviewDoesNotPolluteNumbers(t *testing.T) {
	Forget()
	o := Options{
		Secrets: true, Personal: true, ShortPlaceholders: true, Model: shortPersonModel,
		Columns: []ColumnRule{{Column: "姓名", Action: ColumnMask}},
	}
	table := "姓名,订单号\n王五,ORD-1\n赵六,ORD-2"
	if got := Preview(table, o); !strings.Contains(got, "{{姓名1}}") {
		t.Fatalf("preview %q", got)
	}
	out, _ := Mask("张三", o)
	if !strings.Contains(out, "{{姓名1}}") {
		t.Fatalf("preview consumed a number: %q", out)
	}
}

func TestColumnsOffChangesNothing(t *testing.T) {
	Forget()
	asked := 0
	o := Options{
		Secrets: true, Personal: true,
		Model: func(ts []string) [][]Found { asked += len(ts); return make([][]Found, len(ts)) },
	}
	in := "姓名,订单号\n张三,ORD-1\n李四,ORD-2"
	out, _ := Mask(in, o)
	if asked != 1 || !strings.Contains(out, "张三") {
		t.Fatalf("columns off still changed the text or skipped model: %q, asked %d", out, asked)
	}
}
