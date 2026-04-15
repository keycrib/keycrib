package ratelimit

import (
	"sync"
	"time"
)

type entry struct {
	timestamps []time.Time
}

type Limiter struct {
	mu      sync.Mutex
	entries map[string]*entry
	limit   int
	window  time.Duration
}

func New(limit int, window time.Duration) *Limiter {
	l := &Limiter{
		entries: make(map[string]*entry),
		limit:   limit,
		window:  window,
	}
	go l.cleanup()
	return l
}

func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-l.window)

	e, ok := l.entries[key]
	if !ok {
		l.entries[key] = &entry{timestamps: []time.Time{now}}
		return true
	}

	valid := e.timestamps[:0]
	for _, ts := range e.timestamps {
		if ts.After(cutoff) {
			valid = append(valid, ts)
		}
	}
	e.timestamps = valid

	if len(e.timestamps) >= l.limit {
		return false
	}

	e.timestamps = append(e.timestamps, now)
	return true
}

func (l *Limiter) cleanup() {
	ticker := time.NewTicker(l.window)
	defer ticker.Stop()
	for range ticker.C {
		l.mu.Lock()
		now := time.Now()
		cutoff := now.Add(-l.window)
		for key, e := range l.entries {
			valid := e.timestamps[:0]
			for _, ts := range e.timestamps {
				if ts.After(cutoff) {
					valid = append(valid, ts)
				}
			}
			if len(valid) == 0 {
				delete(l.entries, key)
			} else {
				e.timestamps = valid
			}
		}
		l.mu.Unlock()
	}
}

type RateLimitConfig struct {
	Login         int `json:"login_rate_limit"`
	Register      int `json:"register_rate_limit"`
	PasswordReset int `json:"password_reset_rate_limit"`
}

func DefaultConfig() RateLimitConfig {
	return RateLimitConfig{
		Login:         10,
		Register:      5,
		PasswordReset: 3,
	}
}

type Manager struct {
	mu       sync.RWMutex
	limiters map[string]*Limiter
	window   time.Duration
	defaults RateLimitConfig
}

func NewManager(window time.Duration) *Manager {
	return &Manager{
		limiters: make(map[string]*Limiter),
		window:   window,
		defaults: DefaultConfig(),
	}
}

func (m *Manager) AllowLogin(tenantID, ip string, perTenantLimit int) bool {
	limit := perTenantLimit
	if limit <= 0 {
		limit = m.defaults.Login
	}
	return m.getLimiter("login:"+tenantID, limit).Allow(ip)
}

func (m *Manager) AllowRegister(tenantID, ip string, perTenantLimit int) bool {
	limit := perTenantLimit
	if limit <= 0 {
		limit = m.defaults.Register
	}
	return m.getLimiter("register:"+tenantID, limit).Allow(ip)
}

func (m *Manager) AllowPasswordReset(tenantID, ip string, perTenantLimit int) bool {
	limit := perTenantLimit
	if limit <= 0 {
		limit = m.defaults.PasswordReset
	}
	return m.getLimiter("reset:"+tenantID, limit).Allow(ip)
}

func (m *Manager) getLimiter(key string, limit int) *Limiter {
	m.mu.RLock()
	l, ok := m.limiters[key]
	m.mu.RUnlock()
	if ok {
		return l
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok = m.limiters[key]; ok {
		return l
	}
	l = New(limit, m.window)
	m.limiters[key] = l
	return l
}
