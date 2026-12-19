// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package product

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxEncodingLevels      = 3
	maxPathInterpretations = 256
)

var (
	errControlCharInPath          = errors.New("control character in request path")
	errTooManyEncodingLevels      = errors.New("request path exceeds maximum percent-encoding depth")
	errTooManyPathInterpretations = errors.New("request path produces too many interpretations")
)

// expandPathInterpretations expands rawPath into every path interpretation an
// upstream server or proxy might resolve it to (lenient full, unreserved-only,
// and slash-preserving percent-decoding; overlong UTF-8 and Unicode compatibility
// folding; query and fragment truncation; backslash folding; matrix ';'
// parameter stripping; segment trailing-space trimming; slash merging; and
// strict RFC 3986 section 5.2.4 dot-segment removal).
//
// It returns an error if the path contains control characters, exceeds 3
// percent-encoding levels, or yields more than 256 distinct interpretations.
func expandPathInterpretations(rawPath string) ([]string, error) {
	if isCleanASCIIPath(rawPath) {
		return []string{rawPath}, nil
	}
	if hasControlChar(rawPath) {
		return nil, errControlCharInPath
	}

	type decodeState struct {
		path  string
		depth int
	}

	seen := make(map[string]struct{}, 16)
	minDepth := make(map[string]int, 16)
	var ordered []string
	var decodeQueue []decodeState

	addDecoded := func(p string, depth int) error {
		if hasControlChar(p) {
			return errControlCharInPath
		}
		if prevDepth, ok := minDepth[p]; ok {
			if depth < prevDepth {
				minDepth[p] = depth
				decodeQueue = append(decodeQueue, decodeState{path: p, depth: depth})
			}
			return nil
		}
		if len(seen) >= maxPathInterpretations {
			return errTooManyPathInterpretations
		}
		seen[p] = struct{}{}
		minDepth[p] = depth
		ordered = append(ordered, p)
		decodeQueue = append(decodeQueue, decodeState{path: p, depth: depth})
		return nil
	}

	if err := addDecoded(rawPath, 0); err != nil {
		return nil, err
	}

	// Phase A: decoding expansion with bounded percent-encoding depth.
	decoders := []func(string) (string, bool){
		decodePercentAll,
		decodePercentUnreserved,
		decodePercentKeepSlashes,
	}
	for head := 0; head < len(decodeQueue); head++ {
		cur := decodeQueue[head]

		for _, fn := range decoders {
			if next, changed := fn(cur.path); changed {
				if cur.depth >= maxEncodingLevels {
					return nil, errTooManyEncodingLevels
				}
				if err := addDecoded(next, cur.depth+1); err != nil {
					return nil, err
				}
			}
		}

		if folded, changed := foldOverlongUTF8(cur.path); changed {
			if err := addDecoded(folded, cur.depth); err != nil {
				return nil, err
			}
		}

		if compat, changed := foldUnicodeCompat(cur.path); changed {
			if err := addDecoded(compat, cur.depth); err != nil {
				return nil, err
			}
		}
	}

	// Phase B: structural normalization closure across all decoded variants.
	addNormalized := func(p string) error {
		if hasControlChar(p) {
			return errControlCharInPath
		}
		if _, ok := seen[p]; ok {
			return nil
		}
		if len(seen) >= maxPathInterpretations {
			return errTooManyPathInterpretations
		}
		seen[p] = struct{}{}
		ordered = append(ordered, p)
		return nil
	}

	for head := 0; head < len(ordered); head++ {
		p := ordered[head]

		if idx := strings.IndexByte(p, '?'); idx >= 0 {
			if err := addNormalized(p[:idx]); err != nil {
				return nil, err
			}
		}
		if idx := strings.IndexByte(p, '#'); idx >= 0 {
			if err := addNormalized(p[:idx]); err != nil {
				return nil, err
			}
		}
		if strings.ContainsRune(p, '\\') {
			if err := addNormalized(strings.ReplaceAll(p, "\\", "/")); err != nil {
				return nil, err
			}
		}
		if stripped := stripMatrixParams(p); stripped != p {
			if err := addNormalized(stripped); err != nil {
				return nil, err
			}
		}
		if trimmed := trimSegmentTrailingSpaces(p); trimmed != p {
			if err := addNormalized(trimmed); err != nil {
				return nil, err
			}
		}
		if merged := mergeSlashes(p); merged != p {
			if err := addNormalized(merged); err != nil {
				return nil, err
			}
		}
		if cleaned := removeDotSegments(p); cleaned != p {
			if err := addNormalized(cleaned); err != nil {
				return nil, err
			}
		}
		if folded, changed := foldOverlongUTF8(p); changed {
			if err := addNormalized(folded); err != nil {
				return nil, err
			}
		}
		if compat, changed := foldUnicodeCompat(p); changed {
			if err := addNormalized(compat); err != nil {
				return nil, err
			}
		}
	}

	return ordered, nil
}

// isCleanASCIIPath reports whether p is a normal slash-rooted printable ASCII
// path that cannot change under any decoding or structural normalization step.
func isCleanASCIIPath(p string) bool {
	if len(p) == 0 || p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		b := p[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
		switch b {
		case '%', '\\', ';', '?', '#':
			return false
		case '/':
			if i+1 < len(p) && (p[i+1] == '/' || p[i+1] == '.') {
				return false
			}
		}
	}
	return true
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	for _, r := range s {
		if r != utf8.RuneError && unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func fromHex(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func isUnreserved(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '.' || b == '_' || b == '~'
}

func decodePercentFiltered(s string, shouldDecode func(byte) bool) (string, bool) {
	if !strings.ContainsRune(s, '%') {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHex(s[i+1])
			lo, ok2 := fromHex(s[i+2])
			if ok1 && ok2 {
				val := (hi << 4) | lo
				if shouldDecode(val) {
					b.WriteByte(val)
					i += 3
					changed = true
					continue
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

func decodePercentAll(s string) (string, bool) {
	return decodePercentFiltered(s, func(byte) bool { return true })
}

func decodePercentUnreserved(s string) (string, bool) {
	return decodePercentFiltered(s, isUnreserved)
}

func decodePercentKeepSlashes(s string) (string, bool) {
	return decodePercentFiltered(s, func(v byte) bool {
		return v != '/' && v != '\\'
	})
}

// foldOverlongUTF8 decodes overlong 2-, 3-, and 4-byte UTF-8 sequences that
// represent ASCII code points (0x00..0x7F) into their single-byte ASCII form.
func foldOverlongUTF8(s string) (string, bool) {
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		c0 := s[i]
		if c0 < 0x80 {
			if changed {
				b.WriteByte(c0)
			}
			i++
			continue
		}
		// 2-byte overlong: 1100000x 10xxxxxx -> U+0000..U+007F
		if (c0 == 0xc0 || c0 == 0xc1) && i+1 < len(s) && (s[i+1]&0xc0) == 0x80 {
			cp := uint32(c0&0x1f)<<6 | uint32(s[i+1]&0x3f)
			if cp <= 0x7f {
				if !changed {
					b.Grow(len(s))
					b.WriteString(s[:i])
					changed = true
				}
				b.WriteByte(byte(cp))
				i += 2
				continue
			}
		}
		// 3-byte overlong: 11100000 100000xx 10xxxxxx -> U+0000..U+007F
		if c0 == 0xe0 && i+2 < len(s) && (s[i+1]&0xc0) == 0x80 && (s[i+2]&0xc0) == 0x80 {
			cp := uint32(c0&0x0f)<<12 | uint32(s[i+1]&0x3f)<<6 | uint32(s[i+2]&0x3f)
			if cp <= 0x7f {
				if !changed {
					b.Grow(len(s))
					b.WriteString(s[:i])
					changed = true
				}
				b.WriteByte(byte(cp))
				i += 3
				continue
			}
		}
		// 4-byte overlong: 11110000 10000000 100000xx 10xxxxxx -> U+0000..U+007F
		if c0 == 0xf0 && i+3 < len(s) && (s[i+1]&0xc0) == 0x80 && (s[i+2]&0xc0) == 0x80 && (s[i+3]&0xc0) == 0x80 {
			cp := uint32(c0&0x07)<<18 | uint32(s[i+1]&0x3f)<<12 | uint32(s[i+2]&0x3f)<<6 | uint32(s[i+3]&0x3f)
			if cp <= 0x7f {
				if !changed {
					b.Grow(len(s))
					b.WriteString(s[:i])
					changed = true
				}
				b.WriteByte(byte(cp))
				i += 4
				continue
			}
		}
		if changed {
			b.WriteByte(c0)
		}
		i++
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

// foldUnicodeCompat maps Unicode compatibility characters (NFKC/fullwidth/dot
// leaders/slash homoglyphs) that can normalize into path-significant ASCII
// characters, without adding external dependencies.
func foldUnicodeCompat(s string) (string, bool) {
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		if s[i] < utf8.RuneSelf {
			if changed {
				b.WriteByte(s[i])
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		var repl string
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			// Fullwidth ASCII variants (e.g. U+FF0E -> '.', U+FF0F -> '/', U+FF3C -> '\')
			repl = string(byte(r - 0xFF00 + 0x20))
		case r == 0x2024 || r == 0x3002 || r == 0xFE52 || r == 0xFF61:
			repl = "."
		case r == 0x2025:
			repl = ".."
		case r == 0x2026:
			repl = "..."
		case r == 0x2044 || r == 0x2215 || r == 0x29F8:
			repl = "/"
		case r == 0xFE68 || r == 0x29F9:
			repl = `\`
		case r == 0xFE54:
			repl = ";"
		case r == 0xFE56:
			repl = "?"
		case r == 0xFE5F:
			repl = "#"
		case r == 0xFE6A:
			repl = "%"
		case r == 0x00A0 || (r >= 0x2000 && r <= 0x200A) || r == 0x202F || r == 0x205F || r == 0x3000:
			repl = " "
		}
		if repl != "" {
			if !changed {
				b.Grow(len(s))
				b.WriteString(s[:i])
				changed = true
			}
			b.WriteString(repl)
		} else if changed {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

func stripMatrixParams(p string) string {
	if !strings.ContainsRune(p, ';') {
		return p
	}
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if idx := strings.IndexByte(seg, ';'); idx >= 0 {
			segs[i] = seg[:idx]
		}
	}
	return strings.Join(segs, "/")
}

func trimSegmentTrailingSpaces(p string) string {
	if !strings.ContainsRune(p, ' ') {
		return p
	}
	segs := strings.Split(p, "/")
	changed := false
	for i, seg := range segs {
		trimmed := strings.TrimRight(seg, " ")
		if trimmed != seg {
			segs[i] = trimmed
			changed = true
		}
	}
	if !changed {
		return p
	}
	return strings.Join(segs, "/")
}

func mergeSlashes(p string) string {
	if !strings.Contains(p, "//") {
		return p
	}
	var b strings.Builder
	b.Grow(len(p))
	prevSlash := false
	for i := 0; i < len(p); i++ {
		if p[i] == '/' {
			if !prevSlash {
				b.WriteByte('/')
				prevSlash = true
			}
			continue
		}
		prevSlash = false
		b.WriteByte(p[i])
	}
	return b.String()
}

// removeDotSegments resolves "." and ".." path segments strictly per RFC 3986
// section 5.2.4, preserving empty segments (so "//" is not silently merged
// before ".." pops segments; mergeSlashes produces the merged interpretation
// separately) and preserving trailing slashes.
func removeDotSegments(p string) string {
	if p == "" {
		return ""
	}
	in := p
	out := make([]string, 0, strings.Count(p, "/")+1)
	for len(in) > 0 {
		switch {
		case strings.HasPrefix(in, "../"):
			in = in[3:]
		case strings.HasPrefix(in, "./"):
			in = in[2:]
		case strings.HasPrefix(in, "/./"):
			in = in[2:]
		case in == "/.":
			in = "/"
		case strings.HasPrefix(in, "/../"):
			in = in[3:]
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		case in == "/..":
			in = "/"
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		case in == "." || in == "..":
			in = ""
		default:
			start := 0
			if in[0] == '/' {
				start = 1
			}
			if idx := strings.IndexByte(in[start:], '/'); idx >= 0 {
				end := start + idx
				out = append(out, in[:end])
				in = in[end:]
			} else {
				out = append(out, in)
				in = ""
			}
		}
	}
	return strings.Join(out, "")
}
