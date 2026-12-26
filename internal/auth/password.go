// Package auth проверяет пароли и одноразовые коды администраторов.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	MinPassword = 12
	maxPassword = 256

	// Параметры Argon2id из рекомендаций OWASP.
	argonTime    = 2
	argonMemory  = 19 * 1024 // КиБ
	argonThreads = 1
)

// hashing ограничивает память, которую могут занять одновременные попытки входа.
var hashing = make(chan struct{}, 8)

// PasswordOK проверяет длину. Требований к составу нет: они не делают пароли надёжнее.
func PasswordOK(p string) bool {
	return utf8.RuneCountInString(p) >= MinPassword && len(p) <= maxPassword
}

func derive(password string, salt []byte, time, memory uint32) []byte {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return argon2.IDKey([]byte(password), salt, time, memory, argonThreads, 32)
}

func HashPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		enc.EncodeToString(salt), enc.EncodeToString(derive(password, salt, argonTime, argonMemory)))
}

// dummyHash уравнивает время ответа для существующих и несуществующих логинов.
var dummyHash = HashPassword(rand.Text())

// CheckPassword сравнивает пароль с сохранённым хешем. Пустой хеш означает, что администратора нет.
func CheckPassword(hash, password string) bool {
	known := hash != ""
	if !known {
		hash = dummyHash
	}
	if len(password) > maxPassword {
		return false
	}
	var version int
	var memory, time uint32
	var threads uint8
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	if _, err := fmt.Sscanf(parts[2]+" "+parts[3], "v=%d m=%d,t=%d,p=%d", &version, &memory, &time, &threads); err != nil ||
		version != argon2.Version || threads != argonThreads {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil {
		return false
	}
	return subtle.ConstantTimeCompare(derive(password, salt, time, memory), want) == 1 && known
}
