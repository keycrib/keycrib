package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
	"golang.org/x/oauth2/google"

	"github.com/google/uuid"

	"github.com/brandondkong/keymode/pkg/adapter"
	"github.com/brandondkong/keymode/pkg/auth"
)

var (
	ErrProviderNotFound = errors.New("unknown oauth provider")
	ErrEmailNotFound    = errors.New("oauth provider did not return an email")
)

type UserInfo struct {
	Email       string
	DisplayName string
	ProviderUID string
}

type Provider interface {
	Name() string
	Config() *oauth2.Config
	FetchUserInfo(ctx context.Context, token *oauth2.Token) (*UserInfo, error)
}

type Service struct {
	providers map[string]Provider
	store     adapter.StorageAdapter
	auth      *auth.Service
}

func NewService(store adapter.StorageAdapter, authSvc *auth.Service) *Service {
	return &Service{
		providers: make(map[string]Provider),
		store:     store,
		auth:      authSvc,
	}
}

func (s *Service) RegisterProvider(p Provider) {
	s.providers[p.Name()] = p
}

func (s *Service) GetAuthURL(providerName, state string) (string, error) {
	p, ok := s.providers[providerName]
	if !ok {
		return "", ErrProviderNotFound
	}
	return p.Config().AuthCodeURL(state, oauth2.AccessTypeOffline), nil
}

func (s *Service) HandleCallback(ctx context.Context, providerName, code, tenantID, ipAddress, userAgent string) (*auth.LoginResult, error) {
	p, ok := s.providers[providerName]
	if !ok {
		return nil, ErrProviderNotFound
	}

	token, err := p.Config().Exchange(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("oauth exchange: %w", err)
	}

	info, err := p.FetchUserInfo(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("oauth userinfo: %w", err)
	}

	conn, err := s.store.GetOAuthConnection(ctx, tenantID, providerName, info.ProviderUID)
	if err == nil && conn != nil {
		return s.auth.LoginByUserID(ctx, tenantID, conn.UserID, ipAddress, userAgent)
	}

	user, _ := s.store.GetUserByEmail(ctx, tenantID, info.Email)
	if user == nil {
		now := time.Now().UTC()
		user = &adapter.User{
			ID:          uuid.NewString(),
			TenantID:    tenantID,
			Email:       info.Email,
			DisplayName: info.DisplayName,
			Verified:    true,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := s.store.CreateUser(ctx, user); err != nil {
			return nil, fmt.Errorf("create oauth user: %w", err)
		}
	}

	now := time.Now().UTC()
	newConn := &adapter.OAuthConnection{
		ID:          uuid.NewString(),
		TenantID:    tenantID,
		UserID:      user.ID,
		Provider:    providerName,
		ProviderUID: info.ProviderUID,
		AccessToken: token.AccessToken,
		ExpiresAt:   token.Expiry,
		CreatedAt:   now,
	}
	if token.RefreshToken != "" {
		newConn.RefreshToken = token.RefreshToken
	}
	if err := s.store.CreateOAuthConnection(ctx, newConn); err != nil {
		return nil, fmt.Errorf("create oauth connection: %w", err)
	}

	return s.auth.LoginByUserID(ctx, tenantID, user.ID, ipAddress, userAgent)
}

type GoogleProvider struct {
	cfg *oauth2.Config
}

func NewGoogleProvider(clientID, clientSecret, redirectURL string) *GoogleProvider {
	return &GoogleProvider{
		cfg: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Scopes:       []string{"openid", "email", "profile"},
			Endpoint:     google.Endpoint,
		},
	}
}

func (g *GoogleProvider) Name() string            { return "google" }
func (g *GoogleProvider) Config() *oauth2.Config   { return g.cfg }

func (g *GoogleProvider) FetchUserInfo(ctx context.Context, token *oauth2.Token) (*UserInfo, error) {
	client := g.cfg.Client(ctx, token)
	resp, err := client.Get("https://www.googleapis.com/oauth2/v2/userinfo")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var data struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, err
	}
	if data.Email == "" {
		return nil, ErrEmailNotFound
	}

	return &UserInfo{
		Email:       data.Email,
		DisplayName: data.Name,
		ProviderUID: data.ID,
	}, nil
}

type GitHubProvider struct {
	cfg *oauth2.Config
}

func NewGitHubProvider(clientID, clientSecret, redirectURL string) *GitHubProvider {
	return &GitHubProvider{
		cfg: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Scopes:       []string{"user:email", "read:user"},
			Endpoint:     github.Endpoint,
		},
	}
}

func (g *GitHubProvider) Name() string            { return "github" }
func (g *GitHubProvider) Config() *oauth2.Config   { return g.cfg }

func (g *GitHubProvider) FetchUserInfo(ctx context.Context, token *oauth2.Token) (*UserInfo, error) {
	client := g.cfg.Client(ctx, token)

	resp, err := client.Get("https://api.github.com/user")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var data struct {
		ID    int    `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, err
	}

	if data.Email == "" {
		email, err := g.fetchPrimaryEmail(ctx, client)
		if err != nil {
			return nil, ErrEmailNotFound
		}
		data.Email = email
	}

	displayName := data.Name
	if displayName == "" {
		displayName = data.Login
	}

	return &UserInfo{
		Email:       data.Email,
		DisplayName: displayName,
		ProviderUID: fmt.Sprintf("%d", data.ID),
	}, nil
}

func (g *GitHubProvider) fetchPrimaryEmail(ctx context.Context, client *http.Client) (string, error) {
	resp, err := client.Get("https://api.github.com/user/emails")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := json.Unmarshal(body, &emails); err != nil {
		return "", err
	}

	for _, e := range emails {
		if e.Primary && e.Verified {
			return e.Email, nil
		}
	}
	return "", ErrEmailNotFound
}
