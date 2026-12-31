package redact

import (
	"strings"
	"testing"
)

func shortPersonModel(ts []string) [][]Found {
	out := make([][]Found, len(ts))
	for i, t := range ts {
		for _, name := range []string{"张三", "李四", "王五"} {
			for from := 0; ; {
				a := strings.Index(t[from:], name)
				if a < 0 {
					break
				}
				a += from
				out[i] = append(out[i], Found{Start: a, End: a + len(name), Label: "private_person", Score: 0.9})
				from = a + len(name)
			}
		}
	}
	return out
}

func shortTestOptions() Options {
	Forget()
	return Options{Secrets: true, Personal: true, ShortPlaceholders: true, Model: shortPersonModel}
}

func TestShortPlaceholdersNumberByKindAndPutBack(t *testing.T) {
	o := shortTestOptions()
	in := "张三 李四 张三 13800138000"
	out, n := Mask(in, o)
	if n < 3 {
		t.Fatalf("masked %d values in %q", n, out)
	}
	for _, want := range []string{"{{姓名1}}", "{{姓名2}}", "{{手机号1}}"} {
		if !strings.Contains(out, want) {
			t.Fatalf("%q missing in %q", want, out)
		}
	}
	if strings.Count(out, "{{姓名1}}") != 2 {
		t.Fatalf("same value did not keep its number: %q", out)
	}
	if got := Restore(out, false); got != in {
		t.Fatalf("put back %q, want %q", got, in)
	}
}

func TestShortPlaceholderRestoresOnlyInsideBraces(t *testing.T) {
	o := shortTestOptions()
	Mask("张三", o)
	if got := Restore("姓名1 来了", false); got != "姓名1 来了" {
		t.Fatalf("bare number was put back: %q", got)
	}
	if got := Restore("{{姓名1}} 来了", false); got != "张三 来了" {
		t.Fatalf("placeholder was not put back: %q", got)
	}
	if got := Restore("{{ 姓名1 }} 来了", false); got != "张三 来了" {
		t.Fatalf("spaced placeholder was not put back: %q", got)
	}
}

func TestShortPlaceholderPreviewDoesNotTakeANumber(t *testing.T) {
	o := shortTestOptions()
	if got := Preview("张三 李四", o); got != "{{姓名1}} {{姓名2}}" {
		t.Fatalf("preview %q", got)
	}
	out, _ := Mask("王五", o)
	if !strings.Contains(out, "{{姓名1}}") || strings.Contains(out, "{{姓名3}}") {
		t.Fatalf("preview consumed a number: %q", out)
	}
}

func TestShortPlaceholderWaitsForItsClosingBraces(t *testing.T) {
	o := shortTestOptions()
	Mask("张三", o)
	for _, tail := range []string{"{{", "{{姓", "{{姓名1", "{{姓名1}"} {
		if n := partialTail("他说 " + tail); n == 0 {
			t.Fatalf("partial tail %q was not held", tail)
		}
	}
	if got := Restore("{{姓名1", false); got != "{{姓名1" {
		t.Fatalf("incomplete placeholder was put back: %q", got)
	}
}

func TestShortPlaceholderOffKeepsCanonical(t *testing.T) {
	Forget()
	out, _ := Mask("张三", Options{Secrets: true, Personal: true, Model: shortPersonModel})
	if !placeholderRe.MatchString(out) {
		t.Fatalf("default mask is not a canonical placeholder: %q", out)
	}
	if got := Restore(out, false); got != "张三" {
		t.Fatalf("put back %q", got)
	}
}
