package utils

import (
	"bytes"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"strings"
	"time"
)

const (
	maxAvatarBytes     = 100 * 1024
	maxClientIconBytes = 512 * 1024
	maxImageDimension  = 2048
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
	filename, data, _, err := processRasterImage(r, userID, maxAvatarBytes, false)
	return filename, data, err
}

// ProcessClientIcon reads, validates, and re-encodes an uploaded PNG or JPEG service logo
// in memory, stripping metadata while preserving PNG alpha transparency.
func ProcessClientIcon(r io.Reader, clientID uint64) (string, []byte, string, error) {
	return processRasterImage(r, clientID, maxClientIconBytes, true)
}

func processRasterImage(r io.Reader, ownerID uint64, maxBytes int, allowPNG bool) (string, []byte, string, error) {
	limitMBLabel := fmt.Sprintf("%dKB", maxBytes/1024)
	raw, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	if err != nil {
		return "", nil, "", &AvatarProcessError{Message: "failed to read file", Internal: true}
	}
	if len(raw) == 0 {
		return "", nil, "", &AvatarProcessError{Message: "no file uploaded"}
	}
	if len(raw) > maxBytes {
		return "", nil, "", &AvatarProcessError{Message: fmt.Sprintf("file too large (max %s)", limitMBLabel)}
	}

	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil || (!allowPNG && format != "jpeg") || (allowPNG && format != "jpeg" && format != "png") {
		if allowPNG {
			return "", nil, "", &AvatarProcessError{Message: "only valid PNG or JPG images are allowed"}
		}
		return "", nil, "", &AvatarProcessError{Message: "only valid JPG images are allowed"}
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxImageDimension || cfg.Height > maxImageDimension {
		return "", nil, "", &AvatarProcessError{Message: "image dimensions must be between 1x1 and 2048x2048"}
	}

	var (
		encoded     bytes.Buffer
		ext         string
		contentType string
	)
	switch format {
	case "png":
		img, decErr := png.Decode(bytes.NewReader(raw))
		if decErr != nil {
			return "", nil, "", &AvatarProcessError{Message: "invalid or corrupted PNG image"}
		}
		if encErr := (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&encoded, img); encErr != nil {
			return "", nil, "", &AvatarProcessError{Message: "failed to encode PNG image", Internal: true}
		}
		ext = "png"
		contentType = "image/png"
	default:
		img, decErr := jpeg.Decode(bytes.NewReader(raw))
		if decErr != nil {
			return "", nil, "", &AvatarProcessError{Message: "invalid or corrupted JPG image"}
		}
		if encErr := jpeg.Encode(&encoded, img, &jpeg.Options{Quality: 90}); encErr != nil {
			return "", nil, "", &AvatarProcessError{Message: "failed to encode JPG image", Internal: true}
		}
		ext = "jpg"
		contentType = "image/jpeg"
	}

	suffix, err := GenerateRandomString(4)
	if err != nil {
		suffix = fmt.Sprintf("%d", time.Now().UnixNano()%100000)
	}
	filename := fmt.Sprintf("%d_%d_%s.%s", ownerID, time.Now().Unix(), suffix, ext)
	return filename, encoded.Bytes(), contentType, nil
}
