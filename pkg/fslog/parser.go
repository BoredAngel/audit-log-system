package fslog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

var allowedFieldsByType = map[string]map[string]struct{}{
	TypeSegmentHeader: {
		"type":            {},
		"version":         {},
		"log_id":          {},
		"segment_id":      {},
		"prev_segment_id": {},
		"prev_close_tag":  {},
		"start_epoch":     {},
		"start_next_seq":  {},
		"prev_entry_tag":  {},
		"prev_seal_epoch": {},
		"prev_seal_tag":   {},
		"tag":             {},
	},
	TypeEntry: {
		"type":         {},
		"version":      {},
		"log_id":       {},
		"segment_id":   {},
		"epoch":        {},
		"seq":          {},
		"timestamp_ns": {},
		"prev_tag":     {},
		"payload":      {},
		"payload_hash": {},
		"tag":          {},
	},
	TypeEpochSeal: {
		"type":          {},
		"version":       {},
		"log_id":        {},
		"segment_id":    {},
		"epoch":         {},
		"first_seq":     {},
		"last_seq":      {},
		"entry_count":   {},
		"head_tag":      {},
		"prev_seal_tag": {},
		"seal_mac":      {},
	},
	TypeSegmentClose: {
		"type":            {},
		"version":         {},
		"log_id":          {},
		"segment_id":      {},
		"epoch":           {},
		"close_reason":    {},
		"entry_count":     {},
		"final_next_seq":  {},
		"final_entry_tag": {},
		"last_seal_epoch": {},
		"last_seal_tag":   {},
		"tag":             {},
	},
}

// ParseLineStrict implements Invariant I5's hardened two-pass JSONL record parser:
//   - Pre-checks: MaxLineBytes (1 MiB), UTF-8 validity, non-empty line.
//   - Pass 1 (json.Decoder.Token with UseNumber): enforces MaxJSONDepth, rejects
//     case-folded duplicate keys at every nesting depth (ErrDuplicateKey), rejects
//     unknown or wrong-case top-level keys (ErrUnknownField), requires all expected
//     fields, and rejects trailing tokens (ErrTrailingGarbage).
//   - Pass 2 (typed struct decode with DisallowUnknownFields): rejects floats/overflow
//     for int64 fields (ErrMalformedJSON), captures raw payload bytes via json.RawMessage,
//     and validates payload bounds & JSON object structure.
func ParseLineStrict(line []byte) (ParsedRecord, error) {
	if len(line) > MaxLineBytes {
		return ParsedRecord{}, newVerifyError("", 0, ErrOversizeLine, "line length %d exceeds MaxLineBytes %d", len(line), MaxLineBytes)
	}
	if !utf8.Valid(line) {
		return ParsedRecord{}, newVerifyError("", 0, ErrInvalidUTF8, "line contains invalid UTF-8")
	}
	if len(bytes.TrimSpace(line)) == 0 {
		return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "empty line")
	}

	// Pass 1: Token-level structural and duplicate-key scan.
	recType, topKeys, err := scanJSONObjectStrict(line, MaxJSONDepth)
	if err != nil {
		return ParsedRecord{}, err
	}

	allowed, ok := allowedFieldsByType[recType]
	if !ok {
		return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "unknown or missing record type %q", recType)
	}
	for _, k := range topKeys {
		if _, exists := allowed[k]; !exists {
			return ParsedRecord{}, newVerifyError("", 0, ErrUnknownField, "unknown or wrong-case top-level field %q for %s", k, recType)
		}
	}
	if len(topKeys) != len(allowed) {
		return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "missing required fields for %s (got %d, want %d)", recType, len(topKeys), len(allowed))
	}

	// Pass 2: Strict typed struct decode.
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()

	var out ParsedRecord
	out.Type = recType
	switch recType {
	case TypeSegmentHeader:
		var rec SegmentHeaderRecord
		if err := dec.Decode(&rec); err != nil {
			return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "failed to decode SEGMENT_HEADER: %v", err)
		}
		out.Header = &rec
	case TypeEntry:
		var rec EntryRecord
		if err := dec.Decode(&rec); err != nil {
			return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "failed to decode ENTRY: %v", err)
		}
		trimmed := bytes.TrimSpace(rec.Payload)
		if len(trimmed) == 0 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
			return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "ENTRY payload must be a JSON object")
		}
		if len(rec.Payload) > MaxPayloadBytes {
			return ParsedRecord{}, newVerifyError("", 0, ErrOversizePayload, "payload size %d exceeds MaxPayloadBytes %d", len(rec.Payload), MaxPayloadBytes)
		}
		out.Entry = &rec
	case TypeEpochSeal:
		var rec EpochSealRecord
		if err := dec.Decode(&rec); err != nil {
			return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "failed to decode EPOCH_SEAL: %v", err)
		}
		out.Seal = &rec
	case TypeSegmentClose:
		var rec SegmentCloseRecord
		if err := dec.Decode(&rec); err != nil {
			return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "failed to decode SEGMENT_CLOSE: %v", err)
		}
		out.Close = &rec
	}

	// Confirm no trailing tokens remain after Pass 2 decode.
	if tok, err := dec.Token(); err != io.EOF {
		return ParsedRecord{}, newVerifyError("", 0, ErrTrailingGarbage, "trailing token %v after JSON object", tok)
	}
	return out, nil
}

// ParseLinePermissive is used ONLY when Ablation.DisableI5Strict is enabled,
// demonstrating parser-differential / hostile-input vulnerabilities without I5.
func ParseLinePermissive(line []byte) (ParsedRecord, error) {
	var peek struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(line, &peek); err != nil {
		return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "permissive decode failed: %v", err)
	}
	var out ParsedRecord
	out.Type = peek.Type
	switch peek.Type {
	case TypeSegmentHeader:
		var rec SegmentHeaderRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "permissive decode header failed: %v", err)
		}
		out.Header = &rec
	case TypeEntry:
		var rec EntryRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "permissive decode entry failed: %v", err)
		}
		out.Entry = &rec
	case TypeEpochSeal:
		var rec EpochSealRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "permissive decode seal failed: %v", err)
		}
		out.Seal = &rec
	case TypeSegmentClose:
		var rec SegmentCloseRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "permissive decode close failed: %v", err)
		}
		out.Close = &rec
	default:
		return ParsedRecord{}, newVerifyError("", 0, ErrMalformedJSON, "unknown type %q", peek.Type)
	}
	return out, nil
}

type containerFrame struct {
	isObject  bool
	expectKey bool
	seenKeys  []string
	curKey    string
}

func scanJSONObjectStrict(data []byte, maxDepth int) (string, []string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return "", nil, newVerifyError("", 0, ErrMalformedJSON, "invalid JSON start: %v", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return "", nil, newVerifyError("", 0, ErrMalformedJSON, "top-level JSON value must be an object")
	}

	stack := []containerFrame{{isObject: true, expectKey: true}}
	var topKeys []string
	var recType string
	hasRecType := false

	for len(stack) > 0 {
		tok, err := dec.Token()
		if err != nil {
			return "", nil, newVerifyError("", 0, ErrMalformedJSON, "malformed JSON token: %v", err)
		}

		top := &stack[len(stack)-1]
		if d, isDelim := tok.(json.Delim); isDelim {
			switch d {
			case '{':
				if top.isObject && top.expectKey {
					return "", nil, newVerifyError("", 0, ErrMalformedJSON, "unexpected '{' where object key expected")
				}
				if top.isObject {
					top.expectKey = true
				}
				if len(stack)+1 > maxDepth {
					return "", nil, newVerifyError("", 0, ErrMalformedJSON, "JSON nesting depth exceeds MaxJSONDepth (%d)", maxDepth)
				}
				stack = append(stack, containerFrame{isObject: true, expectKey: true})
			case '}':
				if !top.isObject || !top.expectKey {
					return "", nil, newVerifyError("", 0, ErrMalformedJSON, "unexpected '}'")
				}
				stack = stack[:len(stack)-1]
			case '[':
				if top.isObject && top.expectKey {
					return "", nil, newVerifyError("", 0, ErrMalformedJSON, "unexpected '[' where object key expected")
				}
				if top.isObject {
					top.expectKey = true
				}
				if len(stack)+1 > maxDepth {
					return "", nil, newVerifyError("", 0, ErrMalformedJSON, "JSON nesting depth exceeds MaxJSONDepth (%d)", maxDepth)
				}
				stack = append(stack, containerFrame{isObject: false})
			case ']':
				if top.isObject {
					return "", nil, newVerifyError("", 0, ErrMalformedJSON, "unexpected ']'")
				}
				stack = stack[:len(stack)-1]
			}
			continue
		}

		if top.isObject && top.expectKey {
			key, ok := tok.(string)
			if !ok {
				return "", nil, newVerifyError("", 0, ErrMalformedJSON, "object key must be string")
			}
			for _, prev := range top.seenKeys {
				if strings.EqualFold(prev, key) {
					return "", nil, newVerifyError("", 0, ErrDuplicateKey, "duplicate (case-folded) JSON key %q conflicts with %q", key, prev)
				}
			}
			top.seenKeys = append(top.seenKeys, key)
			top.curKey = key
			top.expectKey = false
			if len(stack) == 1 {
				topKeys = append(topKeys, key)
			}
			continue
		}

		// Primitive value inside object or array.
		if top.isObject {
			if len(stack) == 1 {
				if tok == nil {
					return "", nil, newVerifyError("", 0, ErrMalformedJSON, "top-level field %q cannot be null", top.curKey)
				}
				if num, isNum := tok.(json.Number); isNum && string(num) == "-0" {
					return "", nil, newVerifyError("", 0, ErrMalformedJSON, "non-canonical negative zero for top-level field %q", top.curKey)
				}
			}
			if len(stack) == 1 && top.curKey == "type" {
				s, ok := tok.(string)
				if !ok {
					return "", nil, newVerifyError("", 0, ErrMalformedJSON, "record type must be a string")
				}
				recType = s
				hasRecType = true
			}
			top.expectKey = true
		}
	}

	// Ensure zero trailing tokens or garbage bytes after top-level closing brace.
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return "", nil, newVerifyError("", 0, ErrTrailingGarbage, "trailing garbage after JSON object: %v", err)
		}
		return "", nil, newVerifyError("", 0, ErrTrailingGarbage, "unexpected trailing JSON token %v", tok)
	}
	rest, _ := io.ReadAll(dec.Buffered())
	if len(bytes.TrimSpace(rest)) > 0 {
		return "", nil, newVerifyError("", 0, ErrTrailingGarbage, "trailing non-whitespace bytes after JSON object")
	}

	if !hasRecType {
		return "", nil, newVerifyError("", 0, ErrMalformedJSON, "missing top-level 'type' field")
	}
	return recType, topKeys, nil
}

// ValidateAndCompactPayload validates a user-supplied JSON object payload under I5 limits
// (UTF-8, MaxPayloadBytes, MaxJSONDepth, no case-folded duplicate keys, JSON object) and
// returns its canonical bytes encoded via json.Encoder(SetEscapeHTML(false)) so that
// writeRecordLocked emits byte-for-byte identical payload bytes (including for <, >, &, U+2028, U+2029).
func ValidateAndCompactPayload(raw json.RawMessage) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, newVerifyError("", 0, ErrInvalidUTF8, "payload contains invalid UTF-8")
	}
	var compacted bytes.Buffer
	enc := json.NewEncoder(&compacted)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(raw); err != nil {
		return nil, newVerifyError("", 0, ErrMalformedJSON, "invalid JSON payload: %v", err)
	}
	out := bytes.TrimSuffix(compacted.Bytes(), []byte{'\n'})
	if len(out) == 0 || out[0] != '{' || out[len(out)-1] != '}' {
		return nil, newVerifyError("", 0, ErrMalformedJSON, "payload must be a JSON object")
	}
	if len(out) > MaxPayloadBytes {
		return nil, newVerifyError("", 0, ErrOversizePayload, "payload size %d exceeds MaxPayloadBytes %d", len(out), MaxPayloadBytes)
	}
	// Check nesting depth (inside ENTRY, payload sits at depth 1, so max payload depth is MaxJSONDepth-1)
	// and reject duplicate case-folded keys inside the payload as well.
	if err := scanPayloadObjectStrict(out, MaxJSONDepth-1); err != nil {
		return nil, err
	}
	return out, nil
}

func scanPayloadObjectStrict(data []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return newVerifyError("", 0, ErrMalformedJSON, "invalid payload JSON: %v", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return newVerifyError("", 0, ErrMalformedJSON, "payload must be a JSON object")
	}
	stack := []containerFrame{{isObject: true, expectKey: true}}
	for len(stack) > 0 {
		tok, err := dec.Token()
		if err != nil {
			return newVerifyError("", 0, ErrMalformedJSON, "malformed payload JSON: %v", err)
		}
		top := &stack[len(stack)-1]
		if d, isDelim := tok.(json.Delim); isDelim {
			switch d {
			case '{':
				if top.isObject && top.expectKey {
					return newVerifyError("", 0, ErrMalformedJSON, "unexpected '{' in payload")
				}
				if top.isObject {
					top.expectKey = true
				}
				if len(stack)+1 > maxDepth {
					return newVerifyError("", 0, ErrMalformedJSON, "payload nesting depth exceeds limit (%d)", maxDepth)
				}
				stack = append(stack, containerFrame{isObject: true, expectKey: true})
			case '}':
				if !top.isObject || !top.expectKey {
					return newVerifyError("", 0, ErrMalformedJSON, "unexpected '}' in payload")
				}
				stack = stack[:len(stack)-1]
			case '[':
				if top.isObject && top.expectKey {
					return newVerifyError("", 0, ErrMalformedJSON, "unexpected '[' in payload")
				}
				if top.isObject {
					top.expectKey = true
				}
				if len(stack)+1 > maxDepth {
					return newVerifyError("", 0, ErrMalformedJSON, "payload nesting depth exceeds limit (%d)", maxDepth)
				}
				stack = append(stack, containerFrame{isObject: false})
			case ']':
				if top.isObject {
					return newVerifyError("", 0, ErrMalformedJSON, "unexpected ']' in payload")
				}
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if top.isObject && top.expectKey {
			key, ok := tok.(string)
			if !ok {
				return newVerifyError("", 0, ErrMalformedJSON, "payload key must be string")
			}
			for _, prev := range top.seenKeys {
				if strings.EqualFold(prev, key) {
					return newVerifyError("", 0, ErrDuplicateKey, "duplicate (case-folded) key %q in payload", key)
				}
			}
			top.seenKeys = append(top.seenKeys, key)
			top.expectKey = false
			continue
		}
		if top.isObject {
			top.expectKey = true
		}
	}
	if _, err := dec.Token(); err != io.EOF {
		return newVerifyError("", 0, ErrTrailingGarbage, "trailing token in payload")
	}
	return nil
}

// ReadBoundedLines reads newline-terminated lines from r, enforcing maxLineBytes per line
// BEFORE buffering arbitrarily large input (I5). A non-empty trailing line without '\n'
// returns ErrTrailingGarbage (torn line).
func ReadBoundedLines(r io.Reader, maxLineBytes int, fn func(lineNum int, line []byte) error) error {
	var chunk [32 * 1024]byte
	var buf []byte
	lineNum := 0

	for {
		n, err := r.Read(chunk[:])
		if n > 0 {
			data := chunk[:n]
			for len(data) > 0 {
				nl := bytes.IndexByte(data, '\n')
				if nl == -1 {
					if len(buf)+len(data) > maxLineBytes {
						return newVerifyError("", lineNum+1, ErrOversizeLine, "line exceeds MaxLineBytes (%d)", maxLineBytes)
					}
					buf = append(buf, data...)
					break
				}
				if len(buf)+nl > maxLineBytes {
					return newVerifyError("", lineNum+1, ErrOversizeLine, "line exceeds MaxLineBytes (%d)", maxLineBytes)
				}
				line := append(buf, data[:nl]...)
				lineNum++
				if cbErr := fn(lineNum, line); cbErr != nil {
					return cbErr
				}
				buf = buf[:0]
				data = data[nl+1:]
			}
		}
		if err != nil {
			if err == io.EOF {
				if len(buf) > 0 {
					return newVerifyError("", lineNum+1, ErrTrailingGarbage, "unterminated trailing line (missing newline / torn write)")
				}
				return nil
			}
			return fmt.Errorf("read error: %w", err)
		}
	}
}
