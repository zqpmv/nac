// Package secretbox шифрует секреты перед записью в базу (AES-256-GCM).
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
)

type Box struct{ aead cipher.AEAD }

// New принимает главный ключ: 64 шестнадцатеричных символа.
func New(hexKey string) (*Box, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("master key must be 64 hex characters")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead}, nil
}

// Seal шифрует данные. purpose не даёт подставить секрет одного назначения вместо другого.
func (b *Box) Seal(purpose string, plain []byte) []byte {
	return b.aead.Seal(nil, nil, plain, []byte(purpose))
}

func (b *Box) Open(purpose string, sealed []byte) ([]byte, error) {
	plain, err := b.aead.Open(nil, nil, sealed, []byte(purpose))
	if err != nil {
		return nil, errors.New("cannot decrypt " + purpose + ": wrong master key or damaged data")
	}
	return plain, nil
}
