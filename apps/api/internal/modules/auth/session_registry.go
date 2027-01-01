package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	platformtoken "github.com/bmafazi/kedavra/apps/api/internal/platform/token"
	redisclient "github.com/redis/go-redis/v9"
)

var (
	ErrInactiveSession = errors.New("inactive authentication session")
	ErrRefreshReused   = errors.New("refresh token reuse detected")
)

const (
	keyTokenPrefix     = "auth:token:"
	keySessionPrefix   = "auth:session:"
	keySessionTokens   = "auth:session_tokens:"
	keyUserSessions    = "auth:user_sessions:"
	keyUsedRefresh     = "auth:used_refresh:"
	minimumRegistryTTL = time.Second
)

// SessionRegistry persists active token identifiers and sessions without raw JWTs.
type SessionRegistry struct {
	client *redisclient.Client
	now    func() time.Time
}

func NewSessionRegistry(client *redisclient.Client) *SessionRegistry {
	return &SessionRegistry{client: client, now: time.Now}
}

// Create atomically registers a new session and its access/refresh token pair.
func (r *SessionRegistry) Create(ctx context.Context, userID string, pair platformtoken.Pair) error {
	accessTTL, refreshTTL, err := r.pairTTLs(pair)
	if err != nil {
		return err
	}

	accessHash := platformtoken.HashID(pair.Access.ID)
	refreshHash := platformtoken.HashID(pair.Refresh.ID)
	transaction := r.client.TxPipeline()
	setToken(ctx, transaction, tokenKey(accessHash), userID, pair.SessionID, platformtoken.TypeAccess, accessTTL)
	setToken(ctx, transaction, tokenKey(refreshHash), userID, pair.SessionID, platformtoken.TypeRefresh, refreshTTL)
	transaction.HSet(ctx, sessionKey(pair.SessionID), map[string]any{
		"user_id": userID,
		"status":  "active",
	})
	transaction.Expire(ctx, sessionKey(pair.SessionID), refreshTTL)
	transaction.SAdd(ctx, sessionTokensKey(pair.SessionID), accessHash, refreshHash)
	transaction.Expire(ctx, sessionTokensKey(pair.SessionID), refreshTTL)
	transaction.SAdd(ctx, userSessionsKey(userID), pair.SessionID)
	transaction.Expire(ctx, userSessionsKey(userID), refreshTTL)
	if _, err := transaction.Exec(ctx); err != nil {
		return fmt.Errorf("register authentication session: %w", err)
	}
	return nil
}

// Validate requires matching active token and session records.
func (r *SessionRegistry) Validate(ctx context.Context, userID, sessionID, tokenID, tokenType string) error {
	token, err := r.client.HGetAll(ctx, tokenKey(platformtoken.HashID(tokenID))).Result()
	if err != nil {
		return fmt.Errorf("read token registry: %w", err)
	}
	if token["user_id"] != userID || token["session_id"] != sessionID || token["type"] != tokenType {
		return ErrInactiveSession
	}

	session, err := r.client.HGetAll(ctx, sessionKey(sessionID)).Result()
	if err != nil {
		return fmt.Errorf("read session registry: %w", err)
	}
	if session["user_id"] != userID || session["status"] != "active" {
		return ErrInactiveSession
	}
	return nil
}

// Rotate atomically consumes one refresh token and installs a replacement pair.
// Reusing an already consumed refresh token revokes the entire affected session.
func (r *SessionRegistry) Rotate(ctx context.Context, userID, sessionID, oldRefreshID string, pair platformtoken.Pair) error {
	accessTTL, refreshTTL, err := r.pairTTLs(pair)
	if err != nil {
		return err
	}
	if pair.SessionID != sessionID {
		return ErrInactiveSession
	}

	oldHash := platformtoken.HashID(oldRefreshID)
	accessHash := platformtoken.HashID(pair.Access.ID)
	refreshHash := platformtoken.HashID(pair.Refresh.ID)
	result, err := rotateScript.Run(ctx, r.client, []string{
		tokenKey(oldHash),
		usedRefreshKey(oldHash),
		sessionKey(sessionID),
		sessionTokensKey(sessionID),
		userSessionsKey(userID),
		tokenKey(accessHash),
		tokenKey(refreshHash),
	},
		userID,
		sessionID,
		keyTokenPrefix,
		accessHash,
		refreshHash,
		accessTTL.Milliseconds(),
		refreshTTL.Milliseconds(),
	).Int()
	if err != nil {
		return fmt.Errorf("rotate refresh token: %w", err)
	}
	switch result {
	case 1:
		return nil
	case -1:
		return ErrRefreshReused
	default:
		return ErrInactiveSession
	}
}

// RevokeSession removes the current session and every token registered to it.
func (r *SessionRegistry) RevokeSession(ctx context.Context, userID, sessionID string) error {
	if _, err := revokeSessionScript.Run(ctx, r.client, []string{
		sessionKey(sessionID),
		sessionTokensKey(sessionID),
		userSessionsKey(userID),
	}, keyTokenPrefix, sessionID).Result(); err != nil {
		return fmt.Errorf("revoke authentication session: %w", err)
	}
	return nil
}

// RevokeUserSessions removes every active session and token for one user.
func (r *SessionRegistry) RevokeUserSessions(ctx context.Context, userID string) error {
	if _, err := revokeUserSessionsScript.Run(ctx, r.client, []string{
		userSessionsKey(userID),
	}, keySessionPrefix, keySessionTokens, keyTokenPrefix).Result(); err != nil {
		return fmt.Errorf("revoke user authentication sessions: %w", err)
	}
	return nil
}

func (r *SessionRegistry) pairTTLs(pair platformtoken.Pair) (time.Duration, time.Duration, error) {
	accessTTL := pair.Access.ExpiresAt.Sub(r.now())
	refreshTTL := pair.Refresh.ExpiresAt.Sub(r.now())
	if accessTTL < minimumRegistryTTL || refreshTTL < minimumRegistryTTL || accessTTL >= refreshTTL {
		return 0, 0, fmt.Errorf("invalid token pair expiry")
	}
	return accessTTL, refreshTTL, nil
}

func setToken(ctx context.Context, commands redisclient.Pipeliner, key, userID, sessionID, tokenType string, ttl time.Duration) {
	commands.HSet(ctx, key, map[string]any{
		"user_id":    userID,
		"session_id": sessionID,
		"type":       tokenType,
	})
	commands.Expire(ctx, key, ttl)
}

func tokenKey(hash string) string        { return keyTokenPrefix + hash }
func sessionKey(sessionID string) string { return keySessionPrefix + sessionID }
func sessionTokensKey(sessionID string) string {
	return keySessionTokens + sessionID
}
func userSessionsKey(userID string) string { return keyUserSessions + userID }
func usedRefreshKey(hash string) string    { return keyUsedRefresh + hash }

var rotateScript = redisclient.NewScript(`
local old_user = redis.call('HGET', KEYS[1], 'user_id')
if not old_user then
    if redis.call('EXISTS', KEYS[2]) == 1 then
        local members = redis.call('SMEMBERS', KEYS[4])
        for _, token_hash in ipairs(members) do
            redis.call('DEL', ARGV[3] .. token_hash)
        end
        redis.call('DEL', KEYS[3], KEYS[4])
        redis.call('SREM', KEYS[5], ARGV[2])
        return -1
    end
    return 0
end
if old_user ~= ARGV[1]
    or redis.call('HGET', KEYS[1], 'session_id') ~= ARGV[2]
    or redis.call('HGET', KEYS[1], 'type') ~= 'refresh'
    or redis.call('HGET', KEYS[3], 'user_id') ~= ARGV[1]
    or redis.call('HGET', KEYS[3], 'status') ~= 'active' then
    return 0
end
local members = redis.call('SMEMBERS', KEYS[4])
for _, token_hash in ipairs(members) do
    redis.call('DEL', ARGV[3] .. token_hash)
end
redis.call('SET', KEYS[2], ARGV[2], 'PX', ARGV[7])
redis.call('HSET', KEYS[6], 'user_id', ARGV[1], 'session_id', ARGV[2], 'type', 'access')
redis.call('PEXPIRE', KEYS[6], ARGV[6])
redis.call('HSET', KEYS[7], 'user_id', ARGV[1], 'session_id', ARGV[2], 'type', 'refresh')
redis.call('PEXPIRE', KEYS[7], ARGV[7])
redis.call('DEL', KEYS[4])
redis.call('SADD', KEYS[4], ARGV[4], ARGV[5])
redis.call('PEXPIRE', KEYS[4], ARGV[7])
redis.call('PEXPIRE', KEYS[3], ARGV[7])
redis.call('SADD', KEYS[5], ARGV[2])
redis.call('PEXPIRE', KEYS[5], ARGV[7])
return 1
`)

var revokeSessionScript = redisclient.NewScript(`
local members = redis.call('SMEMBERS', KEYS[2])
for _, token_hash in ipairs(members) do
    redis.call('DEL', ARGV[1] .. token_hash)
end
redis.call('DEL', KEYS[1], KEYS[2])
redis.call('SREM', KEYS[3], ARGV[2])
return 1
`)

var revokeUserSessionsScript = redisclient.NewScript(`
local sessions = redis.call('SMEMBERS', KEYS[1])
for _, session_id in ipairs(sessions) do
    local tokens_key = ARGV[2] .. session_id
    local members = redis.call('SMEMBERS', tokens_key)
    for _, token_hash in ipairs(members) do
        redis.call('DEL', ARGV[3] .. token_hash)
    end
    redis.call('DEL', ARGV[1] .. session_id, tokens_key)
end
redis.call('DEL', KEYS[1])
return #sessions
`)
