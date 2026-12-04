package utils

import (
	"bytes"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"math"
	"strings"
	"time"
)

const (
	maxAvatarBytes     = 100 * 1024
	maxAvatarDimension = 2048
)

// AvatarProcessError distinguishes client validation failures from server/storage errors.
type AvatarProcessError struct {
	Message  string
	Internal bool
}

func (e *AvatarProcessError) Error() string {
	return e.Message
}

// NormalizePendingBlockKey converts a pending contact session value into the canonical
// identifier key checked by IsBlocked/ApplyBlock.
func NormalizePendingBlockKey(typ string, v interface{}) string {
	if typ == "phone" {
		if phone := ParsePhoneInterface(v); phone != 0 {
			return FormatPhone(phone)
		}
	}
	return strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
}

// ParsePhoneInterface converts a session-stored phone value (float64 from JSON,
// uint64, int, or formatted string) into a normalized uint64 phone number.
func ParsePhoneInterface(v interface{}) uint64 {
	switch val := v.(type) {
	case float64:
		if val < 0 || math.IsNaN(val) || math.IsInf(val, 0) {
			return 0
		}
		return uint64(math.Round(val))
	case int:
		if val < 0 {
			return 0
		}
		return uint64(val)
	case int64:
		if val < 0 {
			return 0
		}
		return uint64(val)
	case uint64:
		return val
	case string:
		parsed, err := ParsePhone(val)
		if err != nil {
			return 0
		}
		return parsed
	default:
		return 0
	}
}

// ProcessAvatarJPEG reads, validates, and re-encodes an uploaded JPEG avatar in memory
// to strip metadata and reject malformed or oversized images before object storage upload.
func ProcessAvatarJPEG(r io.Reader, userID uint64) (string, []byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxAvatarBytes+1))
	if err != nil {
		return "", nil, &AvatarProcessError{Message: "failed to read file", Internal: true}
	}
	if len(raw) == 0 {
		return "", nil, &AvatarProcessError{Message: "no file uploaded"}
	}
	if len(raw) > maxAvatarBytes {
		return "", nil, &AvatarProcessError{Message: "file too large (max 100KB)"}
	}

	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil || format != "jpeg" {
		return "", nil, &AvatarProcessError{Message: "only valid JPG images are allowed"}
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxAvatarDimension || cfg.Height > maxAvatarDimension {
		return "", nil, &AvatarProcessError{Message: "image dimensions must be between 1x1 and 2048x2048"}
	}

	img, err := jpeg.Decode(bytes.NewReader(raw))
	if err != nil {
		return "", nil, &AvatarProcessError{Message: "invalid or corrupted JPG image"}
	}

	var encoded bytes.Buffer
	if err := jpeg.Encode(&encoded, img, &jpeg.Options{Quality: 90}); err != nil {
		return "", nil, &AvatarProcessError{Message: "failed to encode JPG image", Internal: true}
	}

	suffix, err := GenerateRandomString(4)
	if err != nil {
		suffix = fmt.Sprintf("%d", time.Now().UnixNano()%100000)
	}
	filename := fmt.Sprintf("%d_%d_%s.jpg", userID, time.Now().Unix(), suffix)
	return filename, encoded.Bytes(), nil
}
