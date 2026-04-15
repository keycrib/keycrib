package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterAllow(t *testing.T) {
	t.Run("allows up to limit then rejects", func(t *testing.T) {
		l := New(3, 100*time.Millisecond)

		for i := range 3 {
			if !l.Allow("key") {
				t.Fatalf("request %d should be allowed", i+1)
			}
		}

		if l.Allow("key") {
			t.Error("4th request should be rejected")
		}
	})

	t.Run("independent keys", func(t *testing.T) {
		l := New(2, 100*time.Millisecond)

		l.Allow("a")
		l.Allow("a")

		if l.Allow("a") {
			t.Error("key 'a' should be exhausted")
		}
		if !l.Allow("b") {
			t.Error("key 'b' should still be allowed")
		}
	})
}

func TestManagerAllowLogin(t *testing.T) {
	t.Run("uses default limit when perTenantLimit is 0", func(t *testing.T) {
		m := NewManager(100 * time.Millisecond)

		for i := range 10 {
			if !m.AllowLogin("t1", "ip1", 0) {
				t.Fatalf("request %d should be allowed (default limit 10)", i+1)
			}
		}
		if m.AllowLogin("t1", "ip1", 0) {
			t.Error("11th request should be rejected")
		}
	})

	t.Run("uses per-tenant limit when provided", func(t *testing.T) {
		m := NewManager(100 * time.Millisecond)

		for i := range 2 {
			if !m.AllowLogin("t1", "ip1", 2) {
				t.Fatalf("request %d should be allowed", i+1)
			}
		}
		if m.AllowLogin("t1", "ip1", 2) {
			t.Error("3rd request should be rejected")
		}
	})
}

func TestManagerAllowRegister(t *testing.T) {
	t.Run("uses default limit when perTenantLimit is 0", func(t *testing.T) {
		m := NewManager(100 * time.Millisecond)

		for i := range 5 {
			if !m.AllowRegister("t1", "ip1", 0) {
				t.Fatalf("request %d should be allowed (default limit 5)", i+1)
			}
		}
		if m.AllowRegister("t1", "ip1", 0) {
			t.Error("6th request should be rejected")
		}
	})
}

func TestManagerAllowPasswordReset(t *testing.T) {
	t.Run("uses default limit when perTenantLimit is 0", func(t *testing.T) {
		m := NewManager(100 * time.Millisecond)

		for i := range 3 {
			if !m.AllowPasswordReset("t1", "ip1", 0) {
				t.Fatalf("request %d should be allowed (default limit 3)", i+1)
			}
		}
		if m.AllowPasswordReset("t1", "ip1", 0) {
			t.Error("4th request should be rejected")
		}
	})
}
