package appattest

import (
	"errors"
	"fmt"
)

// A minimal CBOR decoder (RFC 8949), just enough for App Attest: unsigned and negative
// integers, byte and text strings, arrays and maps, all with definite lengths.
// Maps decode to map[any]any with int64 or string keys; byte strings to []byte.

var errCBOR = errors.New("cbor")

// decodeCBOR decodes one data item from the start of b and returns it with the number of
// bytes it used, so callers can find what follows (authData packs a COSE key and an
// extensions map back to back).
func decodeCBOR(b []byte) (any, int, error) {
	return decodeItem(b, 0, 0)
}

const maxDepth = 16

func decodeItem(b []byte, i, depth int) (any, int, error) {
	if depth > maxDepth {
		return nil, 0, fmt.Errorf("%w: nested too deep", errCBOR)
	}
	if i >= len(b) {
		return nil, 0, fmt.Errorf("%w: unexpected end of data", errCBOR)
	}
	major, info := b[i]>>5, b[i]&0x1f
	i++

	var n uint64
	switch {
	case info < 24:
		n = uint64(info)
	case info <= 27:
		size := 1 << (info - 24) // 1, 2, 4 or 8 bytes
		if i+size > len(b) {
			return nil, 0, fmt.Errorf("%w: truncated length", errCBOR)
		}
		for _, c := range b[i : i+size] {
			n = n<<8 | uint64(c)
		}
		i += size
	default:
		return nil, 0, fmt.Errorf("%w: unsupported additional info %d", errCBOR, info)
	}

	switch major {
	case 0: // unsigned integer
		if n > 1<<63-1 {
			return nil, 0, fmt.Errorf("%w: integer overflow", errCBOR)
		}
		return int64(n), i, nil
	case 1: // negative integer: -1 - n
		if n > 1<<63-1 {
			return nil, 0, fmt.Errorf("%w: integer overflow", errCBOR)
		}
		return -1 - int64(n), i, nil
	case 2, 3: // byte string, text string
		if n > uint64(len(b)-i) {
			return nil, 0, fmt.Errorf("%w: truncated string", errCBOR)
		}
		end := i + int(n)
		if major == 2 {
			return append([]byte(nil), b[i:end]...), end, nil
		}
		return string(b[i:end]), end, nil
	case 4: // array
		if n > uint64(len(b)-i) { // every element takes at least one byte
			return nil, 0, fmt.Errorf("%w: array too long", errCBOR)
		}
		out := make([]any, 0, n)
		for k := uint64(0); k < n; k++ {
			v, next, err := decodeItem(b, i, depth+1)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, v)
			i = next
		}
		return out, i, nil
	case 5: // map
		if n > uint64(len(b)-i)/2 {
			return nil, 0, fmt.Errorf("%w: map too long", errCBOR)
		}
		out := make(map[any]any, n)
		for k := uint64(0); k < n; k++ {
			key, next, err := decodeItem(b, i, depth+1)
			if err != nil {
				return nil, 0, err
			}
			switch key.(type) {
			case int64, string:
			default:
				return nil, 0, fmt.Errorf("%w: unsupported map key type %T", errCBOR, key)
			}
			v, next, err := decodeItem(b, next, depth+1)
			if err != nil {
				return nil, 0, err
			}
			out[key] = v
			i = next
		}
		return out, i, nil
	default:
		return nil, 0, fmt.Errorf("%w: unsupported major type %d", errCBOR, major)
	}
}
