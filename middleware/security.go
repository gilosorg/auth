package middleware

import (
	"gilosauth/config"
	"net/http"
	"net/url"
	"strings"
)

func buildImageSrcDirective() string {
	base := "img-src 'self' data: blob: https://cdn.jsdelivr.net"
	if config.R2PublicURL == "" {
		return base + "; "
	}
	parsed, err := url.Parse(config.R2PublicURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return base + "; "
	}
	return base + " " + parsed.Scheme + "://" + parsed.Host + "; "
}

// SecurityHeaders adds standard HTTP security headers to every response.
// These protect against clickjacking, MIME-sniffing, XSS, and referrer leakage.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Prevent clickjacking — auth/consent pages must never be framed
		w.Header().Set("X-Frame-Options", "DENY")

		// Prevent MIME type sniffing
		w.Header().Set("X-Content-Type-Options", "nosniff")

		// Strict referrer policy — don't leak any referrer info for an auth server
		w.Header().Set("Referrer-Policy", "no-referrer")

		// Content Security Policy — prevent XSS, inline script injection, and framing
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; "+
				"script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "+
				"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "+
				buildImageSrcDirective()+
				"font-src 'self' https://fonts.gstatic.com; "+
				"object-src 'none'; "+
				"frame-ancestors 'none'; "+
				"base-uri 'self'")

		// Permissions Policy — disable unnecessary browser features
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")

		// HSTS — enforce HTTPS when secure cookies are enabled (production)
		if config.SecureCookies {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		// Prevent caching of sensitive API and auth responses
		if isAPIPath(r.URL.Path) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}

		next.ServeHTTP(w, r)
	})
}

func hasPathSegment(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// isAPIPath checks if the request path is an API, auth, or sensitive page
// where responses must not be cached.
func isAPIPath(path string) bool {
	return path == "/home" ||
		hasPathSegment(path, "/api") ||
		hasPathSegment(path, "/auth") ||
		hasPathSegment(path, "/o") ||
		hasPathSegment(path, "/sessions") ||
		hasPathSegment(path, "/clients") ||
		hasPathSegment(path, "/profile")
}
