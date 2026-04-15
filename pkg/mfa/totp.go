package mfa

import (
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

type TOTPEnrollment struct {
	Secret string `json:"secret"`
	URL    string `json:"url"`
}

func GenerateTOTP(issuer, email string) (*TOTPEnrollment, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: email,
		Algorithm:   otp.AlgorithmSHA1,
		Digits:      otp.DigitsSix,
	})
	if err != nil {
		return nil, err
	}

	return &TOTPEnrollment{
		Secret: key.Secret(),
		URL:    key.URL(),
	}, nil
}

func ValidateTOTP(code, secret string) bool {
	return totp.Validate(code, secret)
}
