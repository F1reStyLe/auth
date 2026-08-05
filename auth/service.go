package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type TokenManager interface {
	Generate(tokenExpiration time.Duration, userID int64) (string, error)
}

type NotificationSender interface {
	SendEmailVerification(ctx context.Context, recipientEmail, verificationURL string, expiresAt time.Time) error
	SendPasswordReset(ctx context.Context, recipientEmail, resetURL string, expiresAt time.Time) error
}

type Service struct {
	repo            Repository
	tokens          TokenManager
	notifier        NotificationSender
	tokenExpiration time.Duration
	refreshTokenTTL time.Duration
	verifyTokenTTL  time.Duration
	resetTokenTTL   time.Duration
	appBaseURL      string
}

func NewService(
	repo Repository,
	tokens TokenManager,
	notifier NotificationSender,
	tokenExpiration time.Duration,
	refreshTokenTTL time.Duration,
	verifyTokenTTL time.Duration,
	resetTokenTTL time.Duration,
	appBaseURL string,
) *Service {
	if notifier == nil {
		notifier = noopNotifier{}
	}

	return &Service{
		repo:            repo,
		tokens:          tokens,
		notifier:        notifier,
		tokenExpiration: tokenExpiration,
		refreshTokenTTL: refreshTokenTTL,
		verifyTokenTTL:  verifyTokenTTL,
		resetTokenTTL:   resetTokenTTL,
		appBaseURL:      strings.TrimRight(strings.TrimSpace(appBaseURL), "/"),
	}
}

type noopNotifier struct{}

func (noopNotifier) SendEmailVerification(context.Context, string, string, time.Time) error {
	return nil
}
func (noopNotifier) SendPasswordReset(context.Context, string, string, time.Time) error { return nil }

func getHash(pwd []byte) (string, error) {
	hash, err := bcrypt.GenerateFromPassword(pwd, bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func generateOpaqueToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func (s *Service) Register(ctx context.Context, req RegisterRequest) (*RegisterResponse, error) {
	req.Email = normalizeEmail(req.Email)
	req.Username = strings.TrimSpace(req.Username)
	req.Password = strings.TrimSpace(req.Password)

	if err := validateEmail(req.Email); err != nil {
		return nil, err
	}
	if err := validateUsername(req.Username); err != nil {
		return nil, err
	}
	if err := validatePassword(req.Password); err != nil {
		return nil, err
	}

	hash, err := getHash([]byte(req.Password))
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	user, err := s.repo.CreateUser(ctx, CreateUserParams{
		Email:         req.Email,
		Username:      req.Username,
		PasswordHash:  hash,
		Role:          RoleUser,
		AccountStatus: AccountStatusActive,
	})
	if err != nil {
		return nil, err
	}

	if _, err := s.repo.UpsertUserProfile(ctx, UserProfile{
		UserID:   user.ID,
		FullName: strings.TrimSpace(req.Username),
		Timezone: "UTC",
	}); err != nil {
		return nil, err
	}

	rawToken, expiresAt, err := s.issueOneTimeToken(ctx, user.ID, tokenPurposeVerifyEmail, s.verifyTokenTTL)
	if err != nil {
		return nil, err
	}
	if err := s.notifier.SendEmailVerification(ctx, user.Email, s.buildEmailVerificationURL(rawToken), expiresAt); err != nil {
		return nil, fmt.Errorf("send verification email: %w", err)
	}

	return &RegisterResponse{
		Status: "created",
	}, nil
}

func getUser(s *Service, ctx context.Context, req LoginRequest) (*User, error) {
	if email := strings.TrimSpace(strings.ToLower(req.Email)); email != "" {
		return s.repo.GetUserByEmail(ctx, email)
	}
	if username := strings.TrimSpace(req.Username); username != "" {
		return s.repo.GetUserByUsername(ctx, username)
	}
	return nil, ErrInvalidCredentials
}

func (s *Service) Login(ctx context.Context, req LoginRequest) (*TokenResponse, error) {
	req.Email = normalizeEmail(req.Email)
	req.Username = strings.TrimSpace(req.Username)
	req.Password = strings.TrimSpace(req.Password)

	if req.Email == "" && req.Username == "" {
		return nil, fmt.Errorf("%w: email or username is required", ErrInvalidInput)
	}
	if req.Email != "" {
		if err := validateEmail(req.Email); err != nil {
			return nil, err
		}
	}
	if req.Password == "" {
		return nil, fmt.Errorf("%w: password is required", ErrInvalidInput)
	}

	user, err := getUser(s, ctx, req)
	if err != nil {
		return nil, err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		return nil, ErrInvalidCredentials
	}
	if user.EmailVerifiedAt == nil {
		return nil, ErrEmailNotVerified
	}
	if err := ensureUserAvailable(user); err != nil {
		return nil, err
	}

	resp, err := s.issueSession(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if err := s.repo.CreateAuditLog(ctx, CreateAuditLogParams{
		UserID:  &user.ID,
		Action:  AuditActionLoginSucceeded,
		Details: map[string]any{"method": "password"},
	}); err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *Service) Refresh(ctx context.Context, req RefreshTokenRequest) (*TokenResponse, error) {
	refreshToken := strings.TrimSpace(req.RefreshToken)
	if refreshToken == "" {
		return nil, ErrInvalidToken
	}

	session, err := s.repo.GetSessionByTokenHash(ctx, hashToken(refreshToken))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if session.RevokedAt != nil {
		return nil, ErrInvalidToken
	}
	if now.After(session.ExpiresAt) {
		return nil, ErrTokenExpired
	}

	user, err := s.repo.GetUserByID(ctx, session.UserID)
	if err != nil {
		return nil, err
	}
	if err := ensureUserAvailable(user); err != nil {
		return nil, err
	}

	newRefreshToken, err := generateOpaqueToken()
	if err != nil {
		return nil, err
	}

	rotatedSession, err := s.repo.RotateSessionToken(ctx, session.ID, hashToken(newRefreshToken), now.Add(s.refreshTokenTTL), now)
	if err != nil {
		return nil, err
	}

	accessToken, err := s.tokens.Generate(s.tokenExpiration, rotatedSession.UserID)
	if err != nil {
		return nil, fmt.Errorf("generate access token: %w", err)
	}
	if err := s.repo.CreateAuditLog(ctx, CreateAuditLogParams{
		UserID:  &user.ID,
		Action:  AuditActionTokenIssued,
		Details: map[string]any{"method": "refresh"},
	}); err != nil {
		return nil, err
	}

	return &TokenResponse{
		AccessToken:           accessToken,
		AccessTokenExpiresAt:  now.Add(s.tokenExpiration),
		RefreshToken:          newRefreshToken,
		RefreshTokenExpiresAt: rotatedSession.ExpiresAt,
	}, nil
}

func (s *Service) Logout(ctx context.Context, req LogoutRequest) error {
	refreshToken := strings.TrimSpace(req.RefreshToken)
	if refreshToken == "" {
		return ErrInvalidToken
	}
	return s.repo.RevokeSessionByTokenHash(ctx, hashToken(refreshToken), time.Now().UTC())
}

func (s *Service) RequestEmailVerification(ctx context.Context, req RequestEmailVerificationRequest) (*OneTimeTokenResponse, error) {
	email := normalizeEmail(req.Email)
	if email == "" {
		return &OneTimeTokenResponse{Status: "accepted"}, nil
	}
	if err := validateEmail(email); err != nil {
		return nil, err
	}
	user, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil {
		if errorsIsCredentialLookup(err) {
			return &OneTimeTokenResponse{Status: "accepted"}, nil
		}
		return nil, err
	}
	if user.EmailVerifiedAt != nil {
		return &OneTimeTokenResponse{Status: "accepted"}, nil
	}
	rawToken, expiresAt, err := s.issueOneTimeToken(ctx, user.ID, tokenPurposeVerifyEmail, s.verifyTokenTTL)
	if err != nil {
		return nil, err
	}
	if err := s.notifier.SendEmailVerification(ctx, user.Email, s.buildEmailVerificationURL(rawToken), expiresAt); err != nil {
		return nil, fmt.Errorf("send verification email: %w", err)
	}
	return &OneTimeTokenResponse{Status: "accepted"}, nil
}

func (s *Service) VerifyEmail(ctx context.Context, req VerifyEmailRequest) error {
	if strings.TrimSpace(req.Token) == "" {
		return fmt.Errorf("%w: token is required", ErrInvalidInput)
	}
	token, err := s.consumeOneTimeToken(ctx, req.Token, tokenPurposeVerifyEmail)
	if err != nil {
		return err
	}
	return s.repo.MarkUserEmailVerified(ctx, token.UserID, time.Now().UTC())
}

func (s *Service) RequestPasswordReset(ctx context.Context, req RequestPasswordResetRequest) (*OneTimeTokenResponse, error) {
	email := normalizeEmail(req.Email)
	if email == "" {
		return &OneTimeTokenResponse{Status: "accepted"}, nil
	}
	if err := validateEmail(email); err != nil {
		return nil, err
	}
	user, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil {
		if errorsIsCredentialLookup(err) {
			return &OneTimeTokenResponse{Status: "accepted"}, nil
		}
		return nil, err
	}
	rawToken, expiresAt, err := s.issueOneTimeToken(ctx, user.ID, tokenPurposeResetPassword, s.resetTokenTTL)
	if err != nil {
		return nil, err
	}
	if err := s.notifier.SendPasswordReset(ctx, user.Email, s.buildPasswordResetURL(rawToken), expiresAt); err != nil {
		return nil, fmt.Errorf("send password reset email: %w", err)
	}
	return &OneTimeTokenResponse{Status: "accepted"}, nil
}

func (s *Service) ResetPassword(ctx context.Context, req ResetPasswordRequest) error {
	if strings.TrimSpace(req.Token) == "" {
		return fmt.Errorf("%w: token is required", ErrInvalidInput)
	}
	if err := validatePassword(strings.TrimSpace(req.NewPassword)); err != nil {
		return err
	}
	token, err := s.consumeOneTimeToken(ctx, req.Token, tokenPurposeResetPassword)
	if err != nil {
		return err
	}
	passwordHash, err := getHash([]byte(req.NewPassword))
	if err != nil {
		return fmt.Errorf("hash new password: %w", err)
	}
	if err := s.repo.UpdatePasswordHash(ctx, token.UserID, passwordHash); err != nil {
		return err
	}
	if err := s.repo.RevokeAllUserSessions(ctx, token.UserID, time.Now().UTC()); err != nil {
		return err
	}
	if err := s.repo.CreateAuditLog(ctx, CreateAuditLogParams{
		UserID: &token.UserID,
		Action: AuditActionPasswordChanged,
	}); err != nil {
		return err
	}
	return nil
}

func (s *Service) GetMe(ctx context.Context, userID int64) (*UserProfileResponse, error) {
	return s.userResponse(ctx, userID)
}

func (s *Service) UpdateMyProfile(ctx context.Context, userID int64, req UpdateProfileRequest) (*UserProfileResponse, error) {
	if err := validateOptionalURL(req.AvatarURL); err != nil {
		return nil, err
	}
	if err := validateTimezone(req.Timezone); err != nil {
		return nil, err
	}
	if _, err := s.repo.UpsertUserProfile(ctx, UserProfile{
		UserID:    userID,
		FullName:  strings.TrimSpace(req.FullName),
		AvatarURL: strings.TrimSpace(req.AvatarURL),
		Status:    strings.TrimSpace(req.Status),
		Timezone:  strings.TrimSpace(req.Timezone),
	}); err != nil {
		return nil, err
	}
	return s.userResponse(ctx, userID)
}

func (s *Service) UpdateUserRole(ctx context.Context, actorID, targetUserID int64, role Role) error {
	actor, err := s.repo.GetUserByID(ctx, actorID)
	if err != nil {
		return err
	}
	if actor.Role != RoleAdmin {
		return ErrForbidden
	}
	if role != RoleUser && role != RoleModerator && role != RoleAdmin {
		return ErrForbidden
	}
	if err := s.repo.UpdateUserRole(ctx, targetUserID, role); err != nil {
		return err
	}
	if err := s.repo.CreateAuditLog(ctx, CreateAuditLogParams{
		UserID:      &targetUserID,
		ActorUserID: &actorID,
		Action:      AuditActionRoleChanged,
		Details:     map[string]any{"role": role},
	}); err != nil {
		return err
	}
	return nil
}

func (s *Service) UpdateUserStatus(ctx context.Context, actorID, targetUserID int64, status AccountStatus) error {
	actor, err := s.repo.GetUserByID(ctx, actorID)
	if err != nil {
		return err
	}
	if actor.Role != RoleAdmin && actor.Role != RoleModerator {
		return ErrForbidden
	}
	if status != AccountStatusActive && status != AccountStatusBlocked && status != AccountStatusDeactivated {
		return ErrForbidden
	}
	if err := s.repo.UpdateAccountStatus(ctx, targetUserID, status); err != nil {
		return err
	}
	if status == AccountStatusBlocked || status == AccountStatusDeactivated {
		if err := s.repo.RevokeAllUserSessions(ctx, targetUserID, time.Now().UTC()); err != nil {
			return err
		}
	}
	action := AuditActionAccountBlocked
	if status == AccountStatusDeactivated {
		action = AuditActionAccountDeactivated
	}
	if status == AccountStatusActive {
		action = AuditActionAccountStatusChanged
	}
	return s.repo.CreateAuditLog(ctx, CreateAuditLogParams{
		UserID:      &targetUserID,
		ActorUserID: &actorID,
		Action:      action,
		Details:     map[string]any{"status": status},
	})
}

func (s *Service) userResponse(ctx context.Context, userID int64) (*UserProfileResponse, error) {
	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	profile, err := s.repo.GetUserProfile(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &UserProfileResponse{
		ID:              user.ID,
		Username:        user.Username,
		Email:           user.Email,
		EmailVerifiedAt: user.EmailVerifiedAt,
		Role:            user.Role,
		AccountStatus:   user.AccountStatus,
		Profile:         *profile,
	}, nil
}

func (s *Service) issueSession(ctx context.Context, userID int64) (*TokenResponse, error) {
	now := time.Now().UTC()
	accessToken, err := s.tokens.Generate(s.tokenExpiration, userID)
	if err != nil {
		return nil, fmt.Errorf("generate access token: %w", err)
	}
	refreshToken, err := generateOpaqueToken()
	if err != nil {
		return nil, err
	}
	session, err := s.repo.CreateSession(ctx, CreateSessionParams{
		UserID:    userID,
		TokenHash: hashToken(refreshToken),
		ExpiresAt: now.Add(s.refreshTokenTTL),
	})
	if err != nil {
		return nil, err
	}
	if err := s.repo.CreateAuditLog(ctx, CreateAuditLogParams{
		UserID:  &userID,
		Action:  AuditActionTokenIssued,
		Details: map[string]any{"method": "issue_session"},
	}); err != nil {
		return nil, err
	}
	return &TokenResponse{
		AccessToken:           accessToken,
		AccessTokenExpiresAt:  now.Add(s.tokenExpiration),
		RefreshToken:          refreshToken,
		RefreshTokenExpiresAt: session.ExpiresAt,
	}, nil
}

func (s *Service) issueOneTimeToken(ctx context.Context, userID int64, purpose string, ttl time.Duration) (string, time.Time, error) {
	rawToken, err := generateOpaqueToken()
	if err != nil {
		return "", time.Time{}, err
	}
	expiresAt := time.Now().UTC().Add(ttl)
	if _, err := s.repo.ReplaceOneTimeToken(ctx, CreateOneTimeTokenParams{
		UserID:    userID,
		Purpose:   purpose,
		TokenHash: hashToken(rawToken),
		ExpiresAt: expiresAt,
	}); err != nil {
		return "", time.Time{}, err
	}
	return rawToken, expiresAt, nil
}

func (s *Service) consumeOneTimeToken(ctx context.Context, rawToken, purpose string) (*OneTimeToken, error) {
	token, err := s.repo.GetValidOneTimeToken(ctx, purpose, hashToken(strings.TrimSpace(rawToken)))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if token.ConsumedAt != nil {
		return nil, ErrInvalidToken
	}
	if now.After(token.ExpiresAt) {
		return nil, ErrTokenExpired
	}
	if err := s.repo.ConsumeOneTimeToken(ctx, token.ID, now); err != nil {
		return nil, err
	}
	return token, nil
}

func ensureUserAvailable(user *User) error {
	switch user.AccountStatus {
	case AccountStatusBlocked:
		return ErrAccountBlocked
	case AccountStatusDeactivated:
		return ErrAccountDeactivated
	default:
		return nil
	}
}

func errorsIsCredentialLookup(err error) bool {
	return err != nil && (strings.Contains(err.Error(), ErrInvalidCredentials.Error()) || strings.Contains(err.Error(), ErrUnauthorized.Error()) || err == ErrInvalidCredentials || err == ErrUnauthorized)
}

func (s *Service) buildEmailVerificationURL(token string) string {
	return s.appBaseURL + "/verify-email?token=" + url.QueryEscape(token)
}

func (s *Service) buildPasswordResetURL(token string) string {
	return s.appBaseURL + "/reset-password?token=" + url.QueryEscape(token)
}
