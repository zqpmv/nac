package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // так требует RFC 6238 и так считают приложения-аутентификаторы
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const totpPeriod = 30

// NewTOTPSecret создаёт секрет на 160 бит.
func NewTOTPSecret() []byte {
	b := make([]byte, 20)
	rand.Read(b)
	return b
}

func TOTPText(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// TOTPURL возвращает адрес для QR-кода.
func TOTPURL(login string, secret []byte) string {
	return "otpauth://totp/" + url.PathEscape("NAC:"+login) + "?issuer=NAC&secret=" + TOTPText(secret)
}

// TOTPCode считает код для номера шага: время Unix, делённое на 30 секунд.
func TOTPCode(secret []byte, step int64) string {
	mac := hmac.New(sha1.New, secret)
	binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0xf
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1_000_000)
}

// CheckTOTP принимает код с отклонением часов до 30 секунд и возвращает его номер шага.
// Код с шагом не новее lastStep уже использован и не подходит.
func CheckTOTP(secret []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	current := now.Unix() / totpPeriod
	for step := current - 1; step <= current+1; step++ {
		if step > lastStep && subtle.ConstantTimeCompare([]byte(TOTPCode(secret, step)), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// NewRecoveryCodes создаёт одноразовые коды на случай потери телефона.
func NewRecoveryCodes() []string {
	out := make([]string, 10)
	for i := range out {
		t := strings.ToLower(rand.Text()[:16]) // 80 бит
		out[i] = t[:4] + "-" + t[4:8] + "-" + t[8:12] + "-" + t[12:]
	}
	return out
}

// NormalizeRecoveryCode убирает то, что человек мог набрать иначе.
func NormalizeRecoveryCode(s string) string {
	return strings.NewReplacer("-", "", " ", "").Replace(strings.ToLower(s))
}
