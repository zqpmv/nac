package web

import (
	"archive/zip"
	"bytes"
	"crypto/sha1" // так Windows обозначает корневой сертификат в профиле сети
	"crypto/x509"
	"fmt"
	"text/template"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/auth"
	"github.com/zqpmv/nac/internal/pki"
	"github.com/zqpmv/nac/internal/store"
)

var enrollTemplates = template.Must(template.New("").Funcs(template.FuncMap{
	"t": func(string) (string, error) { return "", nil }, // настоящая функция зависит от языка
}).ParseFS(files, "enroll/*"))

// enrollmentArchive выпускает сертификат и собирает архив, с которым компьютер подключают к сети.
func (s *server) enrollmentArchive(r *request, d store.Device, password string) ([]byte, error) {
	if d.Method != access.MethodCertificate {
		return nil, errBadRequest
	}
	// Пароль проверяем до выпуска: выпуск сразу отменяет прежний сертификат.
	if !auth.PasswordOK(password) || !printable(password) {
		return nil, store.UserError("archive_password")
	}
	pair, err := s.store.IssueCertificate(r.Context(), r.actor(), s.ca, d.Name)
	if err != nil {
		return nil, err
	}
	p12, err := pkcs12.Modern2023.Encode(pair.Key, pair.Cert, []*x509.Certificate{s.ca.Issuing.Cert, s.ca.Root.Cert}, password)
	if err != nil {
		return nil, err
	}

	texts, err := enrollTemplates.Clone()
	if err != nil {
		return nil, err
	}
	texts.Funcs(template.FuncMap{"t": func(key string) (string, error) { return s.texts.T(r.lang, key) }})
	data := map[string]string{
		"Name": d.Name, "Server": pki.RadiusName, "Issuer": s.ca.Issuing.Cert.Subject.CommonName,
		"RootSHA1": fmt.Sprintf("% x", sha1.Sum(s.ca.Root.Cert.Raw)),
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, body []byte) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: pair.Cert.NotBefore})
		if err == nil {
			_, err = w.Write(body)
		}
		return err
	}
	for name, body := range map[string][]byte{
		d.Name + ".p12": p12, "ca.crt": pki.PEM(s.ca.Root.Cert), "issuing.crt": pki.PEM(s.ca.Issuing.Cert),
	} {
		if err := add(name, body); err != nil {
			return nil, err
		}
	}
	for _, name := range []string{"enroll-windows.ps1", "enroll-linux.sh", "readme.txt"} {
		var out bytes.Buffer
		if name != "enroll-linux.sh" {
			out.WriteString("\ufeff") // без этой метки PowerShell 5 и старый Блокнот читают кириллицу неверно
		}
		if err := texts.ExecuteTemplate(&out, name, data); err != nil {
			return nil, err
		}
		if err := add(name, out.Bytes()); err != nil {
			return nil, err
		}
	}
	err = zw.Close()
	return buf.Bytes(), err
}

func printable(s string) bool {
	for _, c := range s {
		if c < ' ' || c > '~' {
			return false
		}
	}
	return true
}
