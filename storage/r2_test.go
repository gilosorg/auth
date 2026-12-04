package storage

import (
	"context"
	"errors"
	"io"
	"testing"

	"gilosauth/config"
)

func TestSanitizeAndIsPublicMediaKey(t *testing.T) {
	valid := []string{
		"user/icon/1_1788663039.jpg",
		"/user/icon/42_1234_abcd.jpg",
		"client/icon/7_1788663039_abcd.png",
		"/client/icon/7_1788663039_abcd.jpg",
	}
	for _, k := range valid {
		clean := SanitizeKey(k)
		if clean == "" {
			t.Fatalf("expected valid key for %q", k)
		}
		if !IsPublicMediaKey(clean) {
			t.Fatalf("expected IsPublicMediaKey(%q) = true", clean)
		}
	}

	invalid := []string{
		"",
		"/",
		"user/icon/",
		"client/icon/",
		"user/icon/../secret.jpg",
		"client/icon/../secret.png",
		"user\\icon\\test.jpg",
		"user/icon/bad\x00.jpg",
		"private/backups/gilos_auth.db",
		"keys/rsa_private.pem",
	}
	for _, k := range invalid {
		if IsPublicMediaKey(k) {
			t.Fatalf("expected IsPublicMediaKey(%q) = false", k)
		}
	}
}

func TestInitR2Validation(t *testing.T) {
	origEndpoint := config.R2Endpoint
	origAccess := config.R2AccessKeyID
	origSecret := config.R2SecretAccessKey
	origBucket := config.R2Bucket
	origPub := config.R2PublicURL
	origMedia := Media
	t.Cleanup(func() {
		config.R2Endpoint = origEndpoint
		config.R2AccessKeyID = origAccess
		config.R2SecretAccessKey = origSecret
		config.R2Bucket = origBucket
		config.R2PublicURL = origPub
		Media = origMedia
	})

	config.R2Endpoint = "https://acct.r2.cloudflarestorage.com"
	config.R2AccessKeyID = "test-access"
	config.R2SecretAccessKey = "test-secret"
	config.R2Bucket = "gilosauth"
	config.R2PublicURL = "not-a-valid-url"

	if err := InitR2(); err == nil {
		t.Fatalf("expected invalid R2PublicURL to fail InitR2")
	}

	config.R2PublicURL = "https://cdn.gilos.org"
	if err := InitR2(); err != nil {
		t.Fatalf("valid InitR2 failed: %v", err)
	}
}

func TestMemoryStoreURLKeyRefAndRanges(t *testing.T) {
	ctx := context.Background()
	proxyStore := NewMemoryStore("")
	key := OwnerIconKey(UserIconPrefix, "1_1000_abcd.jpg")
	if got := proxyStore.URLForKey(key); got != "/media/user/icon/1_1000_abcd.jpg" {
		t.Fatalf("proxy URLForKey = %q, want /media/user/icon/1_1000_abcd.jpg", got)
	}
	for _, ref := range []string{
		"/media/user/icon/1_1000_abcd.jpg",
		"https://auth.gilos.org/media/user/icon/1_1000_abcd.jpg",
		"https://162188.r2.cloudflarestorage.com/gilosauth/user/icon/1_1000_abcd.jpg",
		"https://pub-abc123.r2.dev/user/icon/1_1000_abcd.jpg",
		"user/icon/1_1000_abcd.jpg",
	} {
		if got := proxyStore.KeyFromRef(ref); got != key {
			t.Fatalf("KeyFromRef(%q) = %q, want %q", ref, got, key)
		}
	}

	cdnStore := NewMemoryStore("https://cdn.gilos.org/")
	clientKey := OwnerIconKey(ClientIconPrefix, "9_1000_logo.png")
	if got := cdnStore.URLForKey(clientKey); got != "https://cdn.gilos.org/client/icon/9_1000_logo.png" {
		t.Fatalf("CDN URLForKey = %q", got)
	}
	if got := cdnStore.KeyFromRef("https://cdn.gilos.org/client/icon/9_1000_logo.png"); got != clientKey {
		t.Fatalf("CDN KeyFromRef = %q, want %q", got, clientKey)
	}

	if err := proxyStore.Put(ctx, key, []byte("0123456789"), "image/jpeg", MediaCacheControl); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, err := proxyStore.Get(ctx, key, "bytes=99-120"); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("out-of-bounds range got err=%v, want ErrInvalidRange", err)
	}
	if _, err := proxyStore.Get(ctx, key, "bytes=0-1,2-3"); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("multi-range got err=%v, want ErrInvalidRange", err)
	}
	obj, err := proxyStore.Get(ctx, key, "bytes=-4")
	if err != nil {
		t.Fatalf("suffix range failed: %v", err)
	}
	tail, _ := io.ReadAll(obj.Body)
	_ = obj.Body.Close()
	if string(tail) != "6789" || obj.ContentRange != "bytes 6-9/10" {
		t.Fatalf("suffix range = (%q, %q), want (6789, bytes 6-9/10)", string(tail), obj.ContentRange)
	}
}

func TestUploadRotateAndCleanupOwnerIcons(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore("")

	// Seed previous, custom-ref, and unrelated owner icons
	oldKey := "user/icon/42_1000_old1.jpg"
	legacyKey := "user/icon/legacy_custom.jpg"
	otherKey := "user/icon/99_1000_keep.jpg"
	for _, k := range []string{oldKey, legacyKey, otherKey} {
		if err := store.Put(ctx, k, []byte("seed"), "image/jpeg", MediaCacheControl); err != nil {
			t.Fatalf("seed Put(%s): %v", k, err)
		}
	}

	// Failed DB write must roll back new object and keep older avatar untouched
	_, err := UploadAndRotateUserAvatar(ctx, store, 42, "42_2000_fail.jpg", []byte("newbytes"), "/media/"+legacyKey, func(string) error {
		return errors.New("db error")
	})
	if err == nil {
		t.Fatalf("expected persist error")
	}
	if _, err := store.Head(ctx, "user/icon/42_2000_fail.jpg"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("failed DB persist should roll back uploaded object, got err=%v", err)
	}
	if _, err := store.Head(ctx, oldKey); err != nil {
		t.Fatalf("old avatar %s should still exist after failed persist: %v", oldKey, err)
	}

	// Successful upload rotates old user files while leaving unrelated users untouched
	newURL, err := UploadAndRotateUserAvatar(ctx, store, 42, "42_2001_ok.jpg", []byte("jpegbytes"), "/media/"+legacyKey, func(url string) error {
		if url != "/media/user/icon/42_2001_ok.jpg" {
			t.Fatalf("unexpected persisted url %q", url)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UploadAndRotateUserAvatar failed: %v", err)
	}
	if newURL != "/media/user/icon/42_2001_ok.jpg" {
		t.Fatalf("newURL = %q", newURL)
	}

	obj, err := store.Get(ctx, "user/icon/42_2001_ok.jpg", "")
	if err != nil {
		t.Fatalf("Get uploaded object failed: %v", err)
	}
	gotBytes, _ := io.ReadAll(obj.Body)
	_ = obj.Body.Close()
	if string(gotBytes) != "jpegbytes" {
		t.Fatalf("stored payload = %q, want jpegbytes", string(gotBytes))
	}

	if _, err := store.Head(ctx, oldKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected old key %s deleted, got err=%v", oldKey, err)
	}
	if _, err := store.Head(ctx, legacyKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected extra key %s deleted, got err=%v", legacyKey, err)
	}
	if _, err := store.Head(ctx, otherKey); err != nil {
		t.Fatalf("unrelated user avatar %s deleted unexpectedly: %v", otherKey, err)
	}

	// Client logos also rotate cleanly without affecting user avatars
	clientOld := "client/icon/5_1000_old.png"
	if err := store.Put(ctx, clientOld, []byte("oldpng"), "image/png", MediaCacheControl); err != nil {
		t.Fatalf("Put client old: %v", err)
	}
	clientURL, err := UploadAndRotateIcon(ctx, store, ClientIconPrefix, 5, "5_2000_new.png", []byte("newpng"), "image/png", "/media/"+clientOld, func(url string) error {
		return nil
	})
	if err != nil || clientURL != "/media/client/icon/5_2000_new.png" {
		t.Fatalf("UploadAndRotateIcon client = (%q, %v)", clientURL, err)
	}
	if _, err := store.Head(ctx, clientOld); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected old client logo deleted, got err=%v", err)
	}

	// Account purge cleanup removes remaining user files cleanly
	CleanupUserAvatars(ctx, store, 42, "", newURL)
	if _, err := store.Head(ctx, "user/icon/42_2001_ok.jpg"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected purged user avatar removed, got err=%v", err)
	}
	if _, err := store.Head(ctx, otherKey); err != nil {
		t.Fatalf("unrelated user avatar removed during user 42 purge: %v", err)
	}
}
