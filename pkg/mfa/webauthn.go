package mfa

import (
	"context"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/brandondkong/keymode/pkg/adapter"
)

var (
	ErrWebAuthnNoCredentials = errors.New("no webauthn credentials registered")
)

type WebAuthnService struct {
	wan   *webauthn.WebAuthn
	store adapter.StorageAdapter
}

func NewWebAuthnService(store adapter.StorageAdapter, rpDisplayName, rpID, rpOrigin string) (*WebAuthnService, error) {
	wan, err := webauthn.New(&webauthn.Config{
		RPDisplayName: rpDisplayName,
		RPID:          rpID,
		RPOrigins:     []string{rpOrigin},
	})
	if err != nil {
		return nil, err
	}
	return &WebAuthnService{wan: wan, store: store}, nil
}

type webAuthnUser struct {
	user  *adapter.User
	creds []webauthn.Credential
}

func (u *webAuthnUser) WebAuthnID() []byte                         { return []byte(u.user.ID) }
func (u *webAuthnUser) WebAuthnName() string                       { return u.user.Email }
func (u *webAuthnUser) WebAuthnDisplayName() string                { return u.user.DisplayName }
func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (s *WebAuthnService) BeginRegistration(ctx context.Context, user *adapter.User) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	existing, _ := s.store.GetWebAuthnCredentialsByUser(ctx, user.TenantID, user.ID)
	wanUser := &webAuthnUser{user: user, creds: toWebAuthnCreds(existing)}
	return s.wan.BeginRegistration(wanUser)
}

func (s *WebAuthnService) FinishRegistration(ctx context.Context, user *adapter.User, sessionData *webauthn.SessionData, response *protocol.ParsedCredentialCreationData) error {
	existing, _ := s.store.GetWebAuthnCredentialsByUser(ctx, user.TenantID, user.ID)
	wanUser := &webAuthnUser{user: user, creds: toWebAuthnCreds(existing)}

	credential, err := s.wan.CreateCredential(wanUser, *sessionData, response)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	cred := &adapter.WebAuthnCredential{
		ID:              uuid.NewString(),
		TenantID:        user.TenantID,
		UserID:          user.ID,
		CredentialID:    credential.ID,
		PublicKey:       credential.PublicKey,
		AttestationType: credential.AttestationType,
		SignCount:       credential.Authenticator.SignCount,
		Name:            "Security Key",
		CreatedAt:       now,
	}

	return s.store.CreateWebAuthnCredential(ctx, cred)
}

func (s *WebAuthnService) BeginLogin(ctx context.Context, user *adapter.User) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	existing, _ := s.store.GetWebAuthnCredentialsByUser(ctx, user.TenantID, user.ID)
	if len(existing) == 0 {
		return nil, nil, ErrWebAuthnNoCredentials
	}
	wanUser := &webAuthnUser{user: user, creds: toWebAuthnCreds(existing)}
	return s.wan.BeginLogin(wanUser)
}

func (s *WebAuthnService) FinishLogin(ctx context.Context, user *adapter.User, sessionData *webauthn.SessionData, response *protocol.ParsedCredentialAssertionData) error {
	existing, _ := s.store.GetWebAuthnCredentialsByUser(ctx, user.TenantID, user.ID)
	wanUser := &webAuthnUser{user: user, creds: toWebAuthnCreds(existing)}

	credential, err := s.wan.ValidateLogin(wanUser, *sessionData, response)
	if err != nil {
		return err
	}

	for _, c := range existing {
		if string(c.CredentialID) == string(credential.ID) {
			_ = s.store.UpdateWebAuthnCredentialSignCount(ctx, user.TenantID, c.ID, credential.Authenticator.SignCount)
			break
		}
	}

	return nil
}

func toWebAuthnCreds(creds []*adapter.WebAuthnCredential) []webauthn.Credential {
	result := make([]webauthn.Credential, 0, len(creds))
	for _, c := range creds {
		result = append(result, webauthn.Credential{
			ID:              c.CredentialID,
			PublicKey:       c.PublicKey,
			AttestationType: c.AttestationType,
			Authenticator: webauthn.Authenticator{
				SignCount: c.SignCount,
			},
		})
	}
	return result
}
