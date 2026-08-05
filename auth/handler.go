package auth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/go-chi/chi/v5"
)

type currentUserProvider interface {
	CurrentUser(r *http.Request) *User
}

type Handler struct {
	service *Service
	current currentUserProvider
}

func NewHandler(service *Service, current currentUserProvider) *Handler {
	return &Handler{service: service, current: current}
}

func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	resp, err := h.service.Register(r.Context(), req)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	resp, err := h.service.Login(r.Context(), req)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req RefreshTokenRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	resp, err := h.service.Refresh(r.Context(), req)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	var req LogoutRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := h.service.Logout(r.Context(), req); err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (h *Handler) RequestEmailVerification(w http.ResponseWriter, r *http.Request) {
	var req RequestEmailVerificationRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	resp, err := h.service.RequestEmailVerification(r.Context(), req)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, resp)
}

func (h *Handler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req VerifyEmailRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := h.service.VerifyEmail(r.Context(), req); err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "verified"})
}

func (h *Handler) RequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	var req RequestPasswordResetRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	resp, err := h.service.RequestPasswordReset(r.Context(), req)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, resp)
}

func (h *Handler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	var req ResetPasswordRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := h.service.ResetPassword(r.Context(), req); err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "password_reset"})
}

func (h *Handler) Me(w http.ResponseWriter, r *http.Request) {
	user := h.current.CurrentUser(r)
	if user == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Please sign in to continue.")
		return
	}
	resp, err := h.service.GetMe(r.Context(), user.ID)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) UpdateMyProfile(w http.ResponseWriter, r *http.Request) {
	user := h.current.CurrentUser(r)
	if user == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Please sign in to continue.")
		return
	}
	var req UpdateProfileRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	resp, err := h.service.UpdateMyProfile(r.Context(), user.ID, req)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) UpdateUserRole(w http.ResponseWriter, r *http.Request) {
	user := h.current.CurrentUser(r)
	if user == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Please sign in to continue.")
		return
	}
	targetID, err := strconv.ParseInt(chi.URLParam(r, "userID"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid user id.")
		return
	}
	var req UpdateUserRoleRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := h.service.UpdateUserRole(r.Context(), user.ID, targetID, req.Role); err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "role_updated"})
}

func (h *Handler) UpdateUserStatus(w http.ResponseWriter, r *http.Request) {
	user := h.current.CurrentUser(r)
	if user == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Please sign in to continue.")
		return
	}
	targetID, err := strconv.ParseInt(chi.URLParam(r, "userID"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid user id.")
		return
	}
	var req UpdateUserStatusRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := h.service.UpdateUserStatus(r.Context(), user.ID, targetID, req.Status); err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "account_status_updated"})
}

func (h *Handler) writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUserAlreadyExists):
		writeError(w, http.StatusConflict, "user_already_exists", "Email or username is already in use.")
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrWeakPassword):
		writeError(w, http.StatusBadRequest, errorCode(err), userMessage(err))
	case errors.Is(err, ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Email, username, or password is incorrect.")
	case errors.Is(err, ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "unauthorized", "Please sign in to continue.")
	case errors.Is(err, ErrInvalidToken):
		writeError(w, http.StatusUnauthorized, "invalid_token", "Token is invalid or already used.")
	case errors.Is(err, ErrTokenExpired):
		writeError(w, http.StatusUnauthorized, "token_expired", "Token expired. Request a new one or sign in again.")
	case errors.Is(err, ErrEmailNotVerified):
		writeError(w, http.StatusForbidden, "email_not_verified", "Please verify your email before signing in.")
	case errors.Is(err, ErrAccountBlocked):
		writeError(w, http.StatusForbidden, "account_blocked", "Your account is blocked. Contact support.")
	case errors.Is(err, ErrAccountDeactivated):
		writeError(w, http.StatusForbidden, "account_deactivated", "Your account is deactivated. Contact support.")
	case errors.Is(err, ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "Internal server error.")
	}
}

type errorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorResponse{Error: message, Code: code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decodeJSON(r *http.Request, dst any) error {
	const maxBodyBytes = 1 << 20

	r.Body = io.NopCloser(io.LimitReader(r.Body, maxBodyBytes))
	defer r.Body.Close()

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(dst); err != nil {
		switch {
		case errors.Is(err, io.EOF):
			return errors.New("request body is required")
		default:
			return errors.New("invalid request body")
		}
	}

	if decoder.More() {
		return errors.New("request body must contain a single JSON object")
	}

	return nil
}

func errorCode(err error) string {
	switch {
	case errors.Is(err, ErrWeakPassword):
		return "weak_password"
	case errors.Is(err, ErrInvalidInput):
		return "invalid_input"
	default:
		return "error"
	}
}

func userMessage(err error) string {
	if errors.Is(err, ErrWeakPassword) {
		return "Password must be 12-72 characters and include uppercase, lowercase, digit, and special character."
	}

	message := err.Error()
	if errors.Is(err, ErrInvalidInput) {
		message = strings.TrimSpace(strings.TrimPrefix(message, ErrInvalidInput.Error()+":"))
	}
	if message == "" {
		message = "Invalid input."
	}
	return sentence(message)
}

func sentence(message string) string {
	message = strings.TrimSpace(message)
	if message == "" {
		return message
	}

	runes := []rune(message)
	runes[0] = unicode.ToUpper(runes[0])
	if last := runes[len(runes)-1]; last != '.' && last != '!' && last != '?' {
		runes = append(runes, '.')
	}
	return string(runes)
}
