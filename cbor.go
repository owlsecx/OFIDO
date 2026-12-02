package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ====================================================================
//  CBOR (RFC 8949) — definite-length subset used by WebAuthn, hardened:
//  nesting depth, item counts and lengths are bounded by the input size.
// ====================================================================

type cborType int

const (
	cborUint cborType = iota
	cborNint
	cborBytes
	cborText
	cborArray
	cborMap
	cborTag
	cborSimple
	cborFloat
)

type cborValue struct {
	Type   cborType
	Uint   uint64
	Neg    int64
	Bytes  []byte
	Text   string
	Items  []cborValue
	Pairs  []cborPair
	Tag    uint64
	Tagged *cborValue
	Simple byte
	Float  float64
}

type cborPair struct{ K, V cborValue }

type cborReader struct {
	b     []byte
	i     int
	depth int
	items int
}

const cborMaxDepth = 32

func newCBOR(b []byte) *cborReader { return &cborReader{b: b} }

func (r *cborReader) readByte() (byte, error) {
	if r.i >= len(r.b) {
		return 0, errors.New("CBOR: unexpected end of data")
	}
	c := r.b[r.i]
	r.i++
	return c, nil
}

func (r *cborReader) readN(n uint64) ([]byte, error) {
	if n > uint64(len(r.b)-r.i) {
		return nil, fmt.Errorf("CBOR: length %d exceeds the remaining %d bytes", n, len(r.b)-r.i)
	}
	out := r.b[r.i : r.i+int(n)]
	r.i += int(n)
	return out, nil
}

func (r *cborReader) additional(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		b, err := r.readByte()
		return uint64(b), err
	case ai == 25:
		b, err := r.readN(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint16(b)), nil
	case ai == 26:
		b, err := r.readN(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint32(b)), nil
	case ai == 27:
		b, err := r.readN(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(b), nil
	case ai == 31:
		return 0, errors.New("CBOR: indefinite-length items are not allowed in WebAuthn (CTAP2 canonical CBOR)")
	}
	return 0, fmt.Errorf("CBOR: reserved additional info %d", ai)
}

func (r *cborReader) decode() (cborValue, error) {
	r.depth++
	defer func() { r.depth-- }()
	if r.depth > cborMaxDepth {
		return cborValue{}, errors.New("CBOR: nesting deeper than 32 levels")
	}
	if r.items++; r.items > 100000 {
		return cborValue{}, errors.New("CBOR: more than 100000 items")
	}
	b, err := r.readByte()
	if err != nil {
		return cborValue{}, err
	}
	major, ai := b>>5, b&0x1f
	if major == 7 {
		switch ai {
		case 20, 21, 22, 23:
			return cborValue{Type: cborSimple, Simple: ai}, nil
		case 24:
			s, err := r.readByte()
			return cborValue{Type: cborSimple, Simple: s}, err
		case 25:
			bs, err := r.readN(2)
			if err != nil {
				return cborValue{}, err
			}
			return cborValue{Type: cborFloat, Float: halfFloat(binary.BigEndian.Uint16(bs))}, nil
		case 26:
			bs, err := r.readN(4)
			if err != nil {
				return cborValue{}, err
			}
			return cborValue{Type: cborFloat, Float: float64(math.Float32frombits(binary.BigEndian.Uint32(bs)))}, nil
		case 27:
			bs, err := r.readN(8)
			if err != nil {
				return cborValue{}, err
			}
			return cborValue{Type: cborFloat, Float: math.Float64frombits(binary.BigEndian.Uint64(bs))}, nil
		case 31:
			return cborValue{}, errors.New("CBOR: unexpected break")
		}
		return cborValue{Type: cborSimple, Simple: ai}, nil
	}
	n, err := r.additional(ai)
	if err != nil {
		return cborValue{}, err
	}
	// every element takes ≥ 1 byte: a count above the remaining input is a lie
	remaining := uint64(len(r.b) - r.i)
	switch major {
	case 0:
		return cborValue{Type: cborUint, Uint: n}, nil
	case 1:
		if n > math.MaxInt64 {
			return cborValue{}, errors.New("CBOR: negative integer out of range")
		}
		return cborValue{Type: cborNint, Neg: -1 - int64(n)}, nil
	case 2:
		bs, err := r.readN(n)
		return cborValue{Type: cborBytes, Bytes: bs}, err
	case 3:
		bs, err := r.readN(n)
		if err == nil && !utf8.Valid(bs) {
			err = errors.New("CBOR: text string is not valid UTF-8")
		}
		return cborValue{Type: cborText, Text: string(bs)}, err
	case 4:
		if n > remaining {
			return cborValue{}, fmt.Errorf("CBOR: array of %d items in %d bytes", n, remaining)
		}
		items := make([]cborValue, 0, n)
		for i := uint64(0); i < n; i++ {
			v, err := r.decode()
			if err != nil {
				return cborValue{}, err
			}
			items = append(items, v)
		}
		return cborValue{Type: cborArray, Items: items}, nil
	case 5:
		if n > remaining/2 {
			return cborValue{}, fmt.Errorf("CBOR: map of %d pairs in %d bytes", n, remaining)
		}
		pairs := make([]cborPair, 0, n)
		for i := uint64(0); i < n; i++ {
			k, err := r.decode()
			if err != nil {
				return cborValue{}, err
			}
			v, err := r.decode()
			if err != nil {
				return cborValue{}, err
			}
			pairs = append(pairs, cborPair{K: k, V: v})
		}
		return cborValue{Type: cborMap, Pairs: pairs}, nil
	case 6:
		inner, err := r.decode()
		if err != nil {
			return cborValue{}, err
		}
		return cborValue{Type: cborTag, Tag: n, Tagged: &inner}, nil
	}
	return cborValue{}, fmt.Errorf("CBOR: major type %d", major)
}

func halfFloat(h uint16) float64 {
	exp, mant := int(h>>10)&0x1f, float64(h&0x3ff)
	v := 0.0
	switch exp {
	case 0:
		v = mant * math.Pow(2, -24)
	case 31:
		v = math.Inf(1)
		if mant != 0 {
			v = math.NaN()
		}
	default:
		v = (1 + mant/1024) * math.Pow(2, float64(exp-15))
	}
	if h&0x8000 != 0 {
		v = -v
	}
	return v
}

// decodeCBOR decodes one item and rejects trailing bytes.
func decodeCBOR(b []byte) (cborValue, error) {
	r := newCBOR(b)
	v, err := r.decode()
	if err == nil && r.i != len(b) {
		err = fmt.Errorf("CBOR: %d trailing byte(s)", len(b)-r.i)
	}
	return v, err
}

func (v cborValue) asInt() (int64, bool) {
	switch v.Type {
	case cborUint:
		if v.Uint > math.MaxInt64 {
			return 0, false
		}
		return int64(v.Uint), true
	case cborNint:
		return v.Neg, true
	}
	return 0, false
}

func (v cborValue) asBytes() ([]byte, bool) {
	if v.Type == cborBytes {
		return v.Bytes, true
	}
	return nil, false
}

func (v cborValue) asText() (string, bool) {
	if v.Type == cborText {
		return v.Text, true
	}
	return "", false
}

func (v cborValue) mapGetString(key string) (cborValue, bool) {
	if v.Type != cborMap {
		return cborValue{}, false
	}
	for _, p := range v.Pairs {
		if p.K.Type == cborText && p.K.Text == key {
			return p.V, true
		}
	}
	return cborValue{}, false
}

func (v cborValue) mapGetInt(key int64) (cborValue, bool) {
	if v.Type != cborMap {
		return cborValue{}, false
	}
	for _, p := range v.Pairs {
		if n, ok := p.K.asInt(); ok && n == key {
			return p.V, true
		}
	}
	return cborValue{}, false
}

// pretty renders CBOR diagnostic notation (RFC 8949 §8).
func (v cborValue) pretty(indent int) string {
	pad := strings.Repeat("  ", indent)
	switch v.Type {
	case cborUint:
		return strconv.FormatUint(v.Uint, 10)
	case cborNint:
		return strconv.FormatInt(v.Neg, 10)
	case cborBytes:
		if len(v.Bytes) > 64 {
			return "h'" + hex.EncodeToString(v.Bytes[:32]) + "…' (" + strconv.Itoa(len(v.Bytes)) + " bytes)"
		}
		return "h'" + hex.EncodeToString(v.Bytes) + "'"
	case cborText:
		return strconv.Quote(v.Text)
	case cborSimple:
		switch v.Simple {
		case 20:
			return "false"
		case 21:
			return "true"
		case 22:
			return "null"
		case 23:
			return "undefined"
		}
		return fmt.Sprintf("simple(%d)", v.Simple)
	case cborFloat:
		return strconv.FormatFloat(v.Float, 'g', -1, 64)
	case cborTag:
		return fmt.Sprintf("%d(%s)", v.Tag, v.Tagged.pretty(indent))
	case cborArray:
		if len(v.Items) == 0 {
			return "[]"
		}
		var b strings.Builder
		b.WriteString("[\n")
		for i, it := range v.Items {
			b.WriteString(pad + "  " + it.pretty(indent+1))
			if i+1 < len(v.Items) {
				b.WriteString(",")
			}
			b.WriteByte('\n')
		}
		return b.String() + pad + "]"
	case cborMap:
		if len(v.Pairs) == 0 {
			return "{}"
		}
		var b strings.Builder
		b.WriteString("{\n")
		for i, p := range v.Pairs {
			b.WriteString(pad + "  " + p.K.pretty(indent+1) + ": " + p.V.pretty(indent+1))
			if i+1 < len(v.Pairs) {
				b.WriteString(",")
			}
			b.WriteByte('\n')
		}
		return b.String() + pad + "}"
	}
	return "?"
}

type cborWriter struct{ b bytes.Buffer }

func (w *cborWriter) putInitial(major byte, n uint64) {
	switch {
	case n < 24:
		w.b.WriteByte(major<<5 | byte(n))
	case n < 256:
		w.b.Write([]byte{major<<5 | 24, byte(n)})
	case n < 65536:
		w.b.WriteByte(major<<5 | 25)
		w.b.Write(binary.BigEndian.AppendUint16(nil, uint16(n)))
	case n < 1<<32:
		w.b.WriteByte(major<<5 | 26)
		w.b.Write(binary.BigEndian.AppendUint32(nil, uint32(n)))
	default:
		w.b.WriteByte(major<<5 | 27)
		w.b.Write(binary.BigEndian.AppendUint64(nil, n))
	}
}

func (w *cborWriter) encode(v cborValue) {
	switch v.Type {
	case cborUint:
		w.putInitial(0, v.Uint)
	case cborNint:
		w.putInitial(1, uint64(-1-v.Neg))
	case cborBytes:
		w.putInitial(2, uint64(len(v.Bytes)))
		w.b.Write(v.Bytes)
	case cborText:
		w.putInitial(3, uint64(len(v.Text)))
		w.b.WriteString(v.Text)
	case cborArray:
		w.putInitial(4, uint64(len(v.Items)))
		for _, it := range v.Items {
			w.encode(it)
		}
	case cborMap:
		w.putInitial(5, uint64(len(v.Pairs)))
		for _, p := range v.Pairs {
			w.encode(p.K)
			w.encode(p.V)
		}
	case cborTag:
		w.putInitial(6, v.Tag)
		w.encode(*v.Tagged)
	case cborSimple:
		if v.Simple < 24 {
			w.b.WriteByte(0xe0 | v.Simple)
		} else {
			w.b.Write([]byte{0xf8, v.Simple})
		}
	case cborFloat:
		w.b.WriteByte(0xfb)
		w.b.Write(binary.BigEndian.AppendUint64(nil, math.Float64bits(v.Float)))
	}
}

func encodeCBOR(v cborValue) []byte { var w cborWriter; w.encode(v); return w.b.Bytes() }

// small constructors for building test vectors
func cInt(n int64) cborValue {
	if n < 0 {
		return cborValue{Type: cborNint, Neg: n}
	}
	return cborValue{Type: cborUint, Uint: uint64(n)}
}

func cBytes(b []byte) cborValue { return cborValue{Type: cborBytes, Bytes: b} }

func cText(s string) cborValue { return cborValue{Type: cborText, Text: s} }

func cMap(kv ...cborValue) cborValue {
	v := cborValue{Type: cborMap}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Pairs = append(v.Pairs, cborPair{kv[i], kv[i+1]})
	}
	return v
}
