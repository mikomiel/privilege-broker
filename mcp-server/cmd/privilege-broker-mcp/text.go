package main

import (
	"fmt"
	"strings"
	"unicode"
)

// Characters that render as nothing or as a blank although their category is a
// letter, mark or symbol. The list equals the one in privilege_broker/core/text.py.
var blank = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x034f, Hi: 0x034f, Stride: 1},
		{Lo: 0x115f, Hi: 0x1160, Stride: 1},
		{Lo: 0x17b4, Hi: 0x17b5, Stride: 1},
		{Lo: 0x180b, Hi: 0x180f, Stride: 1},
		{Lo: 0x2800, Hi: 0x2800, Stride: 1},
		{Lo: 0x3164, Hi: 0x3164, Stride: 1},
		{Lo: 0xfe00, Hi: 0xfe0f, Stride: 1},
		{Lo: 0xffa0, Hi: 0xffa0, Stride: 1},
	},
	R32: []unicode.Range32{{Lo: 0xe0100, Hi: 0xe01ef, Stride: 1}},
}

// visibleText replaces each character without a visible glyph with its code
// point, for example ⟦U+200B⟧. The marker brackets are replaced too, so that
// plain text cannot imitate a marker. The characters in keep stay unchanged.
func visibleText(text, keep string) string {
	var out strings.Builder
	for _, char := range text {
		visible := unicode.In(char, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S) &&
			!unicode.Is(blank, char) && char != '⟦' && char != '⟧'
		if visible || char == ' ' || strings.ContainsRune(keep, char) {
			out.WriteRune(char)
		} else {
			fmt.Fprintf(&out, "⟦U+%04X⟧", char)
		}
	}
	return out.String()
}

// visibleValue applies visibleText to every name and text in a JSON value.
func visibleValue(value any) any {
	switch value := value.(type) {
	case string:
		return visibleText(value, "")
	case []any:
		for i := range value {
			value[i] = visibleValue(value[i])
		}
	case map[string]any:
		out := make(map[string]any, len(value))
		for name, member := range value {
			out[visibleText(name, "")] = visibleValue(member)
		}
		return out
	}
	return value
}

// visibleResult is visibleValue for a status result. Its stdout and stderr
// members hold command output, so their line feeds and tabs stay.
func visibleResult(result map[string]any) map[string]any {
	out := visibleValue(result).(map[string]any)
	for _, name := range []string{"stdout", "stderr"} {
		if text, ok := result[name].(string); ok {
			out[name] = visibleText(text, "\n\t")
		}
	}
	return out
}
