package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gilosauth/config"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

const (
	// UserIconPrefix is the object key prefix for user profile avatars.
	UserIconPrefix = "user/icon/"
	// ClientIconPrefix is the object key prefix for OAuth client service logos.
	ClientIconPrefix = "client/icon/"
	// MediaCacheControl marks immutable hashed-filename media as cacheable long-term.
	MediaCacheControl = "public, max-age=31536000, immutable"

	defaultS3OpTimeout = 15 * time.Second
)

var (
	// ErrNotFound is returned when a requested object does not exist in storage.
	ErrNotFound = errors.New("storage object not found")
	// ErrInvalidRange is returned when a client requests an unsatisfiable or malformed byte range.
	ErrInvalidRange = errors.New("invalid byte range")
)

// ObjectMeta holds response metadata for a stored object.
type ObjectMeta struct {
	ContentType   string
	ContentLength int64
	ETag          string
}

// ObjectData holds an opened object stream along with response metadata.
type ObjectData struct {
	Body          io.ReadCloser
	ContentType   string
	ContentLength int64
	ETag          string
	ContentRange  string
}

// ObjectStore abstracts S3-compatible object storage operations.
type ObjectStore interface {
	Put(ctx context.Context, key string, data []byte, contentType, cacheControl string) error
	Get(ctx context.Context, key, rangeHeader string) (*ObjectData, error)
	Head(ctx context.Context, key string) (*ObjectMeta, error)
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]string, error)
	URLForKey(key string) string
	KeyFromRef(ref string) string
}

// Media is the active object storage backend used across handlers and maintenance jobs.
var Media ObjectStore

// R2Client wraps S3 operations for Cloudflare R2.
type R2Client struct {
	client    *s3.Client
	bucket    string
	publicURL string
}

// InitR2 initializes the global Cloudflare R2 object store from application config.
func InitR2() error {
	if config.R2Endpoint == "" || config.R2AccessKeyID == "" || config.R2SecretAccessKey == "" || config.R2Bucket == "" {
		return errors.New("R2 credentials are not configured (R2_ACCOUNT_ID/R2_ENDPOINT, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET)")
	}
	if config.R2PublicURL != "" {
		parsed, err := url.ParseRequestURI(config.R2PublicURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return fmt.Errorf("invalid R2_PUBLIC_URL %q: must be a valid http or https URL", config.R2PublicURL)
		}
	}

	client, err := NewR2Client(config.R2Endpoint, config.R2AccessKeyID, config.R2SecretAccessKey, config.R2Bucket, config.R2PublicURL)
	if err != nil {
		return err
	}

	Media = client
	log.Printf("R2 storage initialized: bucket=%s endpoint=%s", config.R2Bucket, config.R2Endpoint)
	return nil
}

// NewR2Client constructs a resilient S3-compatible client targeting Cloudflare R2.
func NewR2Client(endpoint, accessKeyID, secretAccessKey, bucket, publicURL string) (*R2Client, error) {
	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   20,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}

	cfg, err := awsconfig.LoadDefaultConfig(context.Background(),
		awsconfig.WithHTTPClient(httpClient),
		awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(accessKeyID, secretAccessKey, ""),
		),
		awsconfig.WithRegion("auto"),
		awsconfig.WithRequestChecksumCalculation(aws.RequestChecksumCalculationWhenRequired),
		awsconfig.WithResponseChecksumValidation(aws.ResponseChecksumValidationWhenRequired),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to load R2 config: %w", err)
	}

	cleanEndpoint := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	s3Client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(cleanEndpoint)
		o.UsePathStyle = true
	})

	return &R2Client{
		client:    s3Client,
		bucket:    strings.TrimSpace(bucket),
		publicURL: strings.TrimRight(strings.TrimSpace(publicURL), "/"),
	}, nil
}

func withOpTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		return context.WithTimeout(context.Background(), d)
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

// Put uploads bytes under key with the supplied content type and cache headers.
func (r *R2Client) Put(ctx context.Context, key string, data []byte, contentType, cacheControl string) error {
	cleanKey := SanitizeKey(key)
	if cleanKey == "" {
		return errors.New("invalid object key")
	}

	opCtx, cancel := withOpTimeout(ctx, defaultS3OpTimeout)
	defer cancel()

	input := &s3.PutObjectInput{
		Bucket:        aws.String(r.bucket),
		Key:           aws.String(cleanKey),
		Body:          bytes.NewReader(data),
		ContentType:   aws.String(contentType),
		ContentLength: aws.Int64(int64(len(data))),
	}
	if cacheControl != "" {
		input.CacheControl = aws.String(cacheControl)
	}

	if _, err := r.client.PutObject(opCtx, input); err != nil {
		return fmt.Errorf("failed to upload object to R2: %w", err)
	}
	return nil
}

// Get downloads an object (or requested byte range) from R2.
func (r *R2Client) Get(ctx context.Context, key, rangeHeader string) (*ObjectData, error) {
	cleanKey := SanitizeKey(key)
	if cleanKey == "" {
		return nil, ErrNotFound
	}
	if ctx == nil {
		ctx = context.Background()
	}

	input := &s3.GetObjectInput{
		Bucket: aws.String(r.bucket),
		Key:    aws.String(cleanKey),
	}
	if rangeHeader != "" {
		input.Range = aws.String(rangeHeader)
	}

	out, err := r.client.GetObject(ctx, input)
	if err != nil {
		return nil, classifyS3Error(err)
	}

	data := &ObjectData{
		Body: out.Body,
	}
	if out.ContentType != nil {
		data.ContentType = *out.ContentType
	}
	if out.ContentLength != nil {
		data.ContentLength = *out.ContentLength
	}
	if out.ETag != nil {
		data.ETag = *out.ETag
	}
	if out.ContentRange != nil {
		data.ContentRange = *out.ContentRange
	}
	return data, nil
}

// Head retrieves metadata for an object without downloading its payload.
func (r *R2Client) Head(ctx context.Context, key string) (*ObjectMeta, error) {
	cleanKey := SanitizeKey(key)
	if cleanKey == "" {
		return nil, ErrNotFound
	}

	opCtx, cancel := withOpTimeout(ctx, defaultS3OpTimeout)
	defer cancel()

	out, err := r.client.HeadObject(opCtx, &s3.HeadObjectInput{
		Bucket: aws.String(r.bucket),
		Key:    aws.String(cleanKey),
	})
	if err != nil {
		return nil, classifyS3Error(err)
	}

	meta := &ObjectMeta{}
	if out.ContentType != nil {
		meta.ContentType = *out.ContentType
	}
	if out.ContentLength != nil {
		meta.ContentLength = *out.ContentLength
	}
	if out.ETag != nil {
		meta.ETag = *out.ETag
	}
	return meta, nil
}

// Delete removes an object from R2.
func (r *R2Client) Delete(ctx context.Context, key string) error {
	cleanKey := SanitizeKey(key)
	if cleanKey == "" {
		return nil
	}

	opCtx, cancel := withOpTimeout(ctx, defaultS3OpTimeout)
	defer cancel()

	_, err := r.client.DeleteObject(opCtx, &s3.DeleteObjectInput{
		Bucket: aws.String(r.bucket),
		Key:    aws.String(cleanKey),
	})
	if err != nil {
		return fmt.Errorf("failed to delete object from R2: %w", err)
	}
	return nil
}

// List returns object keys matching prefix.
func (r *R2Client) List(ctx context.Context, prefix string) ([]string, error) {
	opCtx, cancel := withOpTimeout(ctx, defaultS3OpTimeout)
	defer cancel()

	var keys []string
	paginator := s3.NewListObjectsV2Paginator(r.client, &s3.ListObjectsV2Input{
		Bucket: aws.String(r.bucket),
		Prefix: aws.String(prefix),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(opCtx)
		if err != nil {
			return nil, fmt.Errorf("failed to list R2 objects: %w", err)
		}
		for _, obj := range page.Contents {
			if obj.Key != nil {
				keys = append(keys, *obj.Key)
			}
		}
	}
	return keys, nil
}

// URLForKey builds the stored public URL or application-relative media URL for key.
func (r *R2Client) URLForKey(key string) string {
	return buildPublicOrProxyURL(r.publicURL, key)
}

// KeyFromRef extracts the normalized object key from an application media path or R2 URL.
func (r *R2Client) KeyFromRef(ref string) string {
	return extractKeyFromRef(ref, r.publicURL)
}

func classifyS3Error(err error) error {
	var notFound *types.NotFound
	var noSuchKey *types.NoSuchKey
	if errors.As(err, &notFound) || errors.As(err, &noSuchKey) {
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	var respErr *smithyhttp.ResponseError
	if errors.As(err, &respErr) {
		switch respErr.HTTPStatusCode() {
		case http.StatusNotFound:
			return fmt.Errorf("%w: %v", ErrNotFound, err)
		case http.StatusRequestedRangeNotSatisfiable:
			return fmt.Errorf("%w: %v", ErrInvalidRange, err)
		}
	}
	return err
}

func buildPublicOrProxyURL(publicURL, key string) string {
	cleanKey := SanitizeKey(key)
	if cleanKey == "" {
		return ""
	}
	if publicURL != "" {
		return strings.TrimRight(publicURL, "/") + "/" + cleanKey
	}
	return "/media/" + cleanKey
}

func extractKeyFromRef(ref, publicURL string) string {
	raw := strings.TrimSpace(ref)
	if raw == "" {
		return ""
	}
	if idx := strings.Index(raw, "?"); idx != -1 {
		raw = raw[:idx]
	}

	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		if strings.HasPrefix(raw, "/media/") {
			return SanitizeKey(strings.TrimPrefix(raw, "/media/"))
		}
		if strings.HasPrefix(raw, "media/") {
			return SanitizeKey(strings.TrimPrefix(raw, "media/"))
		}
		return SanitizeKey(raw)
	}

	if publicURL != "" && strings.HasPrefix(raw, strings.TrimRight(publicURL, "/")+"/") {
		return SanitizeKey(strings.TrimPrefix(raw, strings.TrimRight(publicURL, "/")+"/"))
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}

	if strings.Contains(parsed.Path, "/media/") {
		parts := strings.SplitN(parsed.Path, "/media/", 2)
		if len(parts) == 2 {
			return SanitizeKey(parts[1])
		}
	}

	if strings.HasSuffix(parsed.Hostname(), ".r2.cloudflarestorage.com") {
		trimmedPath := strings.TrimPrefix(parsed.Path, "/")
		sub := strings.SplitN(trimmedPath, "/", 2)
		if len(sub) == 2 {
			return SanitizeKey(sub[1])
		}
	}

	if strings.HasSuffix(parsed.Hostname(), ".r2.dev") {
		return SanitizeKey(parsed.Path)
	}

	return ""
}

// SanitizeKey normalizes an object storage key and rejects traversal or control bytes.
func SanitizeKey(raw string) string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "/"))
	if trimmed == "" || strings.Contains(trimmed, "\\") || strings.ContainsRune(trimmed, 0) {
		return ""
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ""
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == "/" || strings.HasPrefix(cleaned, "..") {
		return ""
	}
	return cleaned
}

// IsPublicMediaKey enforces that HTTP media reads are scoped strictly to public icon prefixes.
func IsPublicMediaKey(key string) bool {
	clean := SanitizeKey(key)
	if clean == "" {
		return false
	}
	if strings.HasPrefix(clean, UserIconPrefix) && len(clean) > len(UserIconPrefix) {
		return true
	}
	if strings.HasPrefix(clean, ClientIconPrefix) && len(clean) > len(ClientIconPrefix) {
		return true
	}
	return false
}

// SanitizeFilename restricts a filename to safe path-free characters.
func SanitizeFilename(name string) string {
	name = path.Base(strings.TrimSpace(name))
	name = strings.ReplaceAll(name, " ", "_")
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" || out == "." || out == ".." {
		return "file"
	}
	return out
}

// OwnerIconKey returns the canonical R2 key under prefix for filename.
func OwnerIconKey(prefix, filename string) string {
	return prefix + SanitizeFilename(filename)
}

// UploadAndRotateIcon uploads an icon under prefix, persists its URL via persist (rolling
// back the uploaded object if persistence fails), and deletes superseded icon objects for ownerID.
func UploadAndRotateIcon(ctx context.Context, store ObjectStore, prefix string, ownerID uint64, filename string, data []byte, contentType, oldIconRef string, persist func(iconURL string) error) (string, error) {
	if store == nil {
		return "", errors.New("media storage is not initialized")
	}

	key := OwnerIconKey(prefix, filename)
	if err := store.Put(ctx, key, data, contentType, MediaCacheControl); err != nil {
		return "", err
	}

	iconURL := store.URLForKey(key)
	if err := persist(iconURL); err != nil {
		_ = store.Delete(ctx, key)
		return "", err
	}

	CleanupOwnerIcons(ctx, store, prefix, ownerID, key, oldIconRef)
	return iconURL, nil
}

// CleanupOwnerIcons deletes old icon objects belonging to ownerID under prefix while preserving keepKey.
func CleanupOwnerIcons(ctx context.Context, store ObjectStore, prefix string, ownerID uint64, keepKey, extraRef string) {
	if store == nil {
		return
	}

	candidates := map[string]struct{}{}
	ownerPrefix := fmt.Sprintf("%s%d_", prefix, ownerID)
	if keys, err := store.List(ctx, ownerPrefix); err == nil {
		for _, k := range keys {
			candidates[k] = struct{}{}
		}
	}

	if extraKey := store.KeyFromRef(extraRef); extraKey != "" && IsPublicMediaKey(extraKey) {
		candidates[extraKey] = struct{}{}
	}

	cleanKeep := SanitizeKey(keepKey)
	for k := range candidates {
		if cleanKeep != "" && k == cleanKeep {
			continue
		}
		if err := store.Delete(ctx, k); err != nil {
			log.Printf("Warning: failed to remove icon object %s: %v", k, err)
		}
	}
}

// UploadAndRotateUserAvatar stores encoded JPEG user avatar bytes and cleans up older avatar objects.
func UploadAndRotateUserAvatar(ctx context.Context, store ObjectStore, userID uint64, filename string, data []byte, oldIconRef string, persist func(iconURL string) error) (string, error) {
	return UploadAndRotateIcon(ctx, store, UserIconPrefix, userID, filename, data, "image/jpeg", oldIconRef, persist)
}

// CleanupUserAvatars deletes avatar objects belonging to userID while preserving keepKey.
func CleanupUserAvatars(ctx context.Context, store ObjectStore, userID uint64, keepKey, extraRef string) {
	CleanupOwnerIcons(ctx, store, UserIconPrefix, userID, keepKey, extraRef)
}

type memoryObject struct {
	data        []byte
	contentType string
	etag        string
}

// MemoryStore provides an in-memory ObjectStore implementation for unit and handler tests.
type MemoryStore struct {
	mu        sync.RWMutex
	objects   map[string]memoryObject
	publicURL string
}

// NewMemoryStore initializes a fresh in-memory ObjectStore.
func NewMemoryStore(publicURL string) *MemoryStore {
	return &MemoryStore{
		objects:   make(map[string]memoryObject),
		publicURL: strings.TrimRight(strings.TrimSpace(publicURL), "/"),
	}
}

// Put stores an object in memory.
func (m *MemoryStore) Put(_ context.Context, key string, data []byte, contentType, _ string) error {
	cleanKey := SanitizeKey(key)
	if cleanKey == "" {
		return errors.New("invalid object key")
	}
	copied := make([]byte, len(data))
	copy(copied, data)
	sum := sha256.Sum256(copied)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`

	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[cleanKey] = memoryObject{
		data:        copied,
		contentType: contentType,
		etag:        etag,
	}
	return nil
}

// Get retrieves an object (with single byte range validation) from memory.
func (m *MemoryStore) Get(_ context.Context, key, rangeHeader string) (*ObjectData, error) {
	cleanKey := SanitizeKey(key)
	m.mu.RLock()
	obj, ok := m.objects[cleanKey]
	m.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}

	payload := obj.data
	var contentRange string
	if rangeHeader != "" {
		if !strings.HasPrefix(rangeHeader, "bytes=") || strings.Contains(rangeHeader, ",") {
			return nil, ErrInvalidRange
		}
		spec := strings.TrimPrefix(rangeHeader, "bytes=")
		parts := strings.SplitN(spec, "-", 2)
		total := int64(len(payload))
		if len(parts) != 2 || total == 0 {
			return nil, ErrInvalidRange
		}
		if parts[0] == "" {
			suffixLen, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil || suffixLen <= 0 {
				return nil, ErrInvalidRange
			}
			if suffixLen > total {
				suffixLen = total
			}
			start := total - suffixLen
			end := total - 1
			payload = payload[start : end+1]
			contentRange = fmt.Sprintf("bytes %d-%d/%d", start, end, total)
		} else {
			start, errStart := strconv.ParseInt(parts[0], 10, 64)
			end := total - 1
			var errEnd error
			if parts[1] != "" {
				end, errEnd = strconv.ParseInt(parts[1], 10, 64)
			}
			if errStart != nil || errEnd != nil || start < 0 || start >= total || end < start {
				return nil, ErrInvalidRange
			}
			if end >= total {
				end = total - 1
			}
			payload = payload[start : end+1]
			contentRange = fmt.Sprintf("bytes %d-%d/%d", start, end, total)
		}
	}

	return &ObjectData{
		Body:          io.NopCloser(bytes.NewReader(payload)),
		ContentType:   obj.contentType,
		ContentLength: int64(len(payload)),
		ETag:          obj.etag,
		ContentRange:  contentRange,
	}, nil
}

// Head returns metadata for an in-memory object.
func (m *MemoryStore) Head(_ context.Context, key string) (*ObjectMeta, error) {
	cleanKey := SanitizeKey(key)
	m.mu.RLock()
	obj, ok := m.objects[cleanKey]
	m.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	return &ObjectMeta{
		ContentType:   obj.contentType,
		ContentLength: int64(len(obj.data)),
		ETag:          obj.etag,
	}, nil
}

// Delete deletes an in-memory object.
func (m *MemoryStore) Delete(_ context.Context, key string) error {
	cleanKey := SanitizeKey(key)
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objects, cleanKey)
	return nil
}

// List returns sorted in-memory keys matching prefix.
func (m *MemoryStore) List(_ context.Context, prefix string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var keys []string
	for k := range m.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// URLForKey builds the URL for an in-memory stored object.
func (m *MemoryStore) URLForKey(key string) string {
	return buildPublicOrProxyURL(m.publicURL, key)
}

// KeyFromRef extracts the normalized key from a path or URL.
func (m *MemoryStore) KeyFromRef(ref string) string {
	return extractKeyFromRef(ref, m.publicURL)
}
