package handler

import (
	"errors"
	"fmt"
	"gilosauth/config"
	"gilosauth/storage"
	"io"
	"net/http"
	"path/filepath"
	"strings"
)

// ResolvePictureURL turns a relative or absolute media icon reference into a public URL.
func ResolvePictureURL(icon string) string {
	trimmed := strings.TrimSpace(icon)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return trimmed
	}
	return strings.TrimRight(config.IssuerURL, "/") + "/" + strings.TrimLeft(trimmed, "/")
}

// MediaHandler streams public media objects from Cloudflare R2 with caching and range support.
func MediaHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rawKey := r.PathValue("key")
	if rawKey == "" {
		rawKey = strings.TrimPrefix(r.URL.Path, "/media/")
	}
	key := storage.SanitizeKey(rawKey)
	if !storage.IsPublicMediaKey(key) {
		http.NotFound(w, r)
		return
	}

	if storage.Media == nil {
		http.Error(w, "media storage unavailable", http.StatusServiceUnavailable)
		return
	}

	setMediaSecurityHeaders(w, key)

	if r.Method == http.MethodHead {
		meta, err := storage.Media.Head(r.Context(), key)
		if err != nil {
			writeMediaError(w, err)
			return
		}
		writeMediaMetaHeaders(w, meta.ContentType, meta.ContentLength, meta.ETag)
		if matchesIfNoneMatch(r, meta.ETag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	rangeHeader := strings.TrimSpace(r.Header.Get("Range"))
	if rangeHeader != "" && (!strings.HasPrefix(rangeHeader, "bytes=") || strings.Contains(rangeHeader, ",")) {
		http.Error(w, "invalid byte range", http.StatusRequestedRangeNotSatisfiable)
		return
	}

	obj, err := storage.Media.Get(r.Context(), key, rangeHeader)
	if err != nil {
		writeMediaError(w, err)
		return
	}
	defer obj.Body.Close()

	writeMediaMetaHeaders(w, obj.ContentType, obj.ContentLength, obj.ETag)
	if matchesIfNoneMatch(r, obj.ETag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if obj.ContentRange != "" {
		w.Header().Set("Content-Range", obj.ContentRange)
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_, _ = io.Copy(w, obj.Body)
}

func setMediaSecurityHeaders(w http.ResponseWriter, key string) {
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD")
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Cache-Control", storage.MediaCacheControl)
	w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=%q", filepath.Base(key)))
}

func writeMediaMetaHeaders(w http.ResponseWriter, contentType string, contentLength int64, etag string) {
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	if contentLength >= 0 {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", contentLength))
	}
	if etag != "" {
		w.Header().Set("ETag", etag)
	}
}

func matchesIfNoneMatch(r *http.Request, etag string) bool {
	header := strings.TrimSpace(r.Header.Get("If-None-Match"))
	if header == "" || etag == "" {
		return false
	}
	target := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	for _, part := range strings.Split(header, ",") {
		candidate := strings.TrimPrefix(strings.TrimSpace(part), "W/")
		if candidate == "*" || candidate == target {
			return true
		}
	}
	return false
}

func writeMediaError(w http.ResponseWriter, err error) {
	if errors.Is(err, storage.ErrNotFound) {
		http.Error(w, "file not found", http.StatusNotFound)
		return
	}
	if errors.Is(err, storage.ErrInvalidRange) {
		http.Error(w, "invalid byte range", http.StatusRequestedRangeNotSatisfiable)
		return
	}
	http.Error(w, "failed to load media object", http.StatusBadGateway)
}
