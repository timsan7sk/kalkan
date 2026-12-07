package jwt

import "errors"

var (
	ErrInvalidKey      = errors.New("key is invalid")
	ErrInvalidKeyType  = errors.New("key is of invalid type")
	ErrHashUnavailable = errors.New("the requested hash function is unavailable")

	ErrTokenMalformed        = errors.New("token is malformed")
	ErrTokenUnverifiable     = errors.New("token is unverifiable")
	ErrTokenSignatureInvalid = errors.New("token signature is invalid")
	ErrTokenModified         = errors.New("token header or claims modified after signing")

	ErrTokenInvalidAudience  = errors.New("token has invalid audience")
	ErrTokenExpired          = errors.New("token is expired")
	ErrTokenUsedBeforeIssued = errors.New("token used before issued")
	ErrTokenInvalidIssuer    = errors.New("token has invalid issuer")
	ErrTokenNotValidYet      = errors.New("token is not valid yet")
	ErrTokenInvalidID        = errors.New("token has invalid id")
	ErrTokenInvalidId        = ErrTokenInvalidID // Deprecated: use ErrTokenInvalidID.
	ErrTokenInvalidClaims    = errors.New("token has invalid claims")

	ErrNilModule              = errors.New("kalkan module is nil")
	ErrEmptyHeader            = errors.New("token header is empty")
	ErrHeaderParamMissing     = errors.New("header parameter is missing")
	ErrHeaderParamInvalidType = errors.New("header parameter has invalid type")
	ErrEmptyClaims            = errors.New("token claims are empty")
	ErrEmptySignature         = errors.New("token signature is empty")
	ErrInvalidMCheck          = errors.New("invalid mcheck value")
	ErrInvalidBIN             = errors.New("invalid organization BIN")
)
