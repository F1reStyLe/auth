package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/F1reStyLe/auth/auth"
	authjwt "github.com/F1reStyLe/auth/token"
)

type userRepository interface {
	GetUserByID(ctx context.Context, id int64) (*auth.User, error)
}

type tokenClaimsParser interface {
	Parse(tokenString string) (*authjwt.Claims, error)
}

type contextKey string

const currentUserKey contextKey = "current_user"

func AuthMiddleware(parser tokenClaimsParser, users userRepository) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenString := bearerToken(r.Header.Get("Authorization"))
			if tokenString == "" {
				writeError(w, http.StatusUnauthorized, "unauthorized", "Please sign in to continue.")
				return
			}

			claims, err := parser.Parse(tokenString)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "invalid_token", "Token is invalid or expired.")
				return
			}

			user, err := users.GetUserByID(r.Context(), claims.UserID)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "unauthorized", "Please sign in to continue.")
				return
			}
			if user.AccountStatus != auth.AccountStatusActive {
				writeError(w, http.StatusForbidden, "forbidden", "Your account is not active.")
				return
			}

			ctx := context.WithValue(r.Context(), currentUserKey, user)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func RequireRoles(roles ...auth.Role) func(http.Handler) http.Handler {
	allowed := make(map[auth.Role]struct{}, len(roles))
	for _, role := range roles {
		allowed[role] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := CurrentUser(r.Context())
			if user == nil {
				writeError(w, http.StatusUnauthorized, "unauthorized", "Please sign in to continue.")
				return
			}
			if _, ok := allowed[user.Role]; !ok {
				writeError(w, http.StatusForbidden, "forbidden", "You do not have permission to perform this action.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func CurrentUser(ctx context.Context) *auth.User {
	user, _ := ctx.Value(currentUserKey).(*auth.User)
	return user
}

func bearerToken(header string) string {
	prefix := "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(header, prefix))
}

type errorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorResponse{Error: message, Code: code})
}
