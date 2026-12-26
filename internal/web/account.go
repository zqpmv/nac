package web

import (
	"encoding/base64"
	"html/template"
	"net/http"

	"rsc.io/qr"

	"github.com/zqpmv/nac/internal/auth"
	"github.com/zqpmv/nac/internal/i18n"
	"github.com/zqpmv/nac/internal/store"
)

func (r *request) setSession(token string) {
	http.SetCookie(r.w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

// chooseLanguage запоминает язык, выбранный до входа.
func (r *request) chooseLanguage() bool {
	lang := r.URL.Query().Get("lang")
	if !i18n.Known(lang) {
		return false
	}
	http.SetCookie(r.w, &http.Cookie{Name: languageCookie, Value: lang, Path: "/", MaxAge: 365 * 24 * 3600,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return true
}

// setup создаёт первого владельца.
func (s *server) setup(r *request) error {
	if r.chooseLanguage() {
		return r.redirect("/setup")
	}
	needed, err := s.store.NeedsSetup(r.Context())
	if err != nil {
		return err
	}
	if !needed {
		return r.redirect("/login")
	}
	form := struct{ Code, Login string }{r.FormValue("code"), store.NormalizeLogin(r.FormValue("login"))}
	if !r.post() {
		return r.render("setup", "page.setup", form)
	}
	if r.FormValue("password") != r.FormValue("repeat") {
		err = store.UserError("password_repeat")
	} else {
		err = s.store.CreateFirstOwner(r.Context(), r.address, form.Code, form.Login, r.FormValue("password"))
	}
	if err != nil {
		return r.invalid(err, "setup", "page.setup", form)
	}
	return s.signIn(r, form.Login, r.FormValue("password"))
}

func (s *server) login(r *request) error {
	if r.chooseLanguage() {
		return r.redirect("/login")
	}
	if r.session != nil && r.session.Verified {
		return r.redirect("/")
	}
	if !r.post() {
		needed, err := s.store.NeedsSetup(r.Context())
		if err != nil {
			return err
		}
		if needed {
			return r.redirect("/setup")
		}
		return r.render("login", "page.login", "")
	}
	return s.signIn(r, r.FormValue("login"), r.FormValue("password"))
}

func (s *server) signIn(r *request, login, password string) error {
	token, err := s.store.Login(r.Context(), r.address, r.UserAgent(), login, password)
	if err != nil {
		return r.invalid(err, "login", "page.login", login)
	}
	r.setSession(token)
	return r.redirect("/verify")
}

type enrollment struct {
	QR     template.URL
	Secret string
}

// verify проверяет одноразовый код, а при первом входе подключает приложение.
func (s *server) verify(r *request) error {
	var data *enrollment // nil: приложение уже подключено
	if !r.session.Admin.HasTOTP {
		secret, err := s.store.PendingTOTP(r.Context(), r.session.ID)
		if err != nil {
			return err
		}
		code, err := qr.Encode(auth.TOTPURL(r.session.Admin.Login, secret), qr.M)
		if err != nil {
			return err
		}
		data = &enrollment{template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())), auth.TOTPText(secret)}
	}
	if !r.post() {
		return r.render("verify", "page.verify", data)
	}
	token, codes, err := s.store.Verify(r.Context(), r.session, r.address, r.UserAgent(), r.FormValue("code"))
	if err != nil {
		return r.invalid(err, "verify", "page.verify", data)
	}
	r.setSession(token)
	if codes == nil {
		return r.redirect("/")
	}
	r.session.Verified = true
	return r.render("recovery", "page.recovery", codes)
}

func (s *server) logout(r *request) error {
	if err := s.store.Logout(r.Context(), r.session.ID); err != nil {
		return err
	}
	r.setSession("")
	return r.redirect("/login")
}

func (s *server) profile(r *request) error {
	sessions, err := s.store.Sessions(r.Context(), r.session.Admin.ID)
	if err != nil {
		return err
	}
	data := struct {
		Sessions []store.SessionInfo
		Current  int64
	}{sessions, r.session.ID}
	if !r.post() {
		return r.render("profile", "page.profile", data)
	}
	switch action := r.FormValue("action"); {
	case action == "password":
		if r.FormValue("password") != r.FormValue("repeat") {
			err = store.UserError("password_repeat")
		} else {
			err = s.store.ChangePassword(r.Context(), r.actor(), r.session.ID, r.FormValue("current"), r.FormValue("password"))
		}
	case r.session.Admin.MustChangePassword:
		return r.redirect("/profile")
	case action == "language":
		if lang := r.FormValue("language"); lang == "" || i18n.Known(lang) {
			err = s.store.SetLanguage(r.Context(), r.session.Admin.ID, lang)
		}
	case action == "recovery":
		var codes []string
		if codes, err = s.store.NewRecoveryCodes(r.Context(), r.actor(), r.FormValue("current")); err == nil {
			return r.render("recovery", "page.recovery", codes)
		}
	case action == "sessions":
		err = s.store.EndOtherSessions(r.Context(), r.actor(), r.session.ID)
	default:
		return errBadRequest
	}
	if err != nil {
		return r.invalid(err, "profile", "page.profile", data)
	}
	return r.redirect("/profile?saved")
}

type adminsPage struct {
	Admins   []store.Admin
	Roles    []store.Role
	Login    string // чей временный пароль показать
	Password string
}

func (s *server) admins(r *request) error {
	var data adminsPage
	var err error
	if r.post() {
		id, role := r.number("id"), store.Role(r.FormValue("role"))
		switch r.FormValue("action") {
		case "create":
			data.Login = store.NormalizeLogin(r.FormValue("login"))
			data.Password, err = s.store.CreateAdmin(r.Context(), r.actor(), data.Login, role)
		case "update":
			err = s.store.UpdateAdmin(r.Context(), r.actor(), id, role, r.FormValue("enabled") != "")
		case "reset":
			data.Login = r.FormValue("login")
			data.Password, err = s.store.ResetAdmin(r.Context(), r.actor(), id)
		case "delete":
			err = s.store.DeleteAdmin(r.Context(), r.actor(), id)
		default:
			return errBadRequest
		}
		if err == nil && data.Password == "" {
			return r.redirect("/admins?saved")
		}
	}
	list, listErr := s.store.Admins(r.Context())
	if listErr != nil {
		return listErr
	}
	data.Admins, data.Roles = list, store.Roles
	if err != nil {
		data.Password = ""
		return r.invalid(err, "admins", "page.admins", data)
	}
	return r.render("admins", "page.admins", data)
}
