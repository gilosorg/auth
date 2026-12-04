package storage

import (
	"context"
	"errors"
	"io"
	"testing"
)

func TestSanitizeAndIsPublicMediaKey(t *testing.T) {
	valid := []string{
		"user/icon/1_1788663039.jpg",
		"/user/icon/42_1234_abcd.jpg",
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
		"user/icon/../secret.jpg",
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

func TestMemoryStoreURLAndKeyFromRef(t *testing.T) {
	proxyStore := NewMemoryStore("")
	key := UserAvatarKey("1_1000_abcd.jpg")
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
	if got := cdnStore.URLForKey(key); got != "https://cdn.gilos.org/user/icon/1_1000_abcd.jpg" {
		t.Fatalf("CDN URLForKey = %q", got)
	}
	if got := cdnStore.KeyFromRef("https://cdn.gilos.org/user/icon/1_1000_abcd.jpg"); got != key {
		t.Fatalf("CDN KeyFromRef = %q, want %q", got, key)
	}
}

func TestUploadRotateAndCleanupUserAvatars(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore("")

	// Seed previous, legacy, and unrelated user avatars
	oldKey := "user/icon/42_1000_old1.jpg"
	legacyKey := "user/icon/42.jpg"
	otherKey := "user/icon/99_1000_keep.jpg"
	for _, k := range []string{oldKey, legacyKey, otherKey} {
		if err := store.Put(ctx, k, []byte("seed"), "image/jpeg", MediaCacheControl); err != nil {
			t.Fatalf("seed Put(%s): %v", k, err)
		}
	}

	// Failed DB write must roll back new object and keep older avatar untouched
	_, err := UploadAndRotateUserAvatar(ctx, store, 42, "42_2000_fail.jpg", []byte("newbytes"), "/media/"+oldKey, func(string) error {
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
	newURL, err := UploadAndRotateUserAvatar(ctx, store, 42, "42_2001_ok.jpg", []byte("jpegbytes"), "/media/"+oldKey, func(url string) error {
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
		t.Fatalf("expected legacy key %s deleted, got err=%v", legacyKey, err)
	}
	if _, err := store.Head(ctx, otherKey); err != nil {
		t.Fatalf("unrelated user avatar %s deleted unexpectedly: %v", otherKey, err)
	}

	// Account purge cleanup removes all remaining files for user 42
	CleanupUserAvatars(ctx, store, 42, "", newURL)
	if _, err := store.Head(ctx, "user/icon/42_2001_ok.jpg"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected purged user avatar removed, got err=%v", err)
	}
	if _, err := store.Head(ctx, otherKey); err != nil {
		t.Fatalf("unrelated user avatar removed during user 42 purge: %v", err)
	}
}
