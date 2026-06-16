package security

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/solocoder/crypto-wallet/internal/config"
	"github.com/solocoder/crypto-wallet/internal/wallet"
	"golang.org/x/time/rate"
)

type RateLimiter struct {
	mu      sync.Mutex
	ipMap   map[string]*rate.Limiter
	tokenMap map[string]*rate.Limiter
}

var limiter = &RateLimiter{
	ipMap:    make(map[string]*rate.Limiter),
	tokenMap: make(map[string]*rate.Limiter),
}

func getIPLimiter(ip string) *rate.Limiter {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	l, exists := limiter.ipMap[ip]
	if !exists {
		cfg := config.AppConfig
		r := rate.Every(time.Duration(cfg.RateLimitWindow) * time.Second / time.Duration(cfg.RateLimitIP))
		l = rate.NewLimiter(r, cfg.RateLimitIP)
		limiter.ipMap[ip] = l
	}
	return l
}

func getTokenLimiter(token string) *rate.Limiter {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	l, exists := limiter.tokenMap[token]
	if !exists {
		cfg := config.AppConfig
		r := rate.Every(time.Duration(cfg.RateLimitWindow) * time.Second / time.Duration(cfg.RateLimitToken))
		l = rate.NewLimiter(r, cfg.RateLimitToken)
		limiter.tokenMap[token] = l
	}
	return l
}

func AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "missing authorization header"})
			c.Abort()
			return
		}

		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || parts[0] != "Bearer" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid authorization format"})
			c.Abort()
			return
		}

		token := parts[1]
		expectedToken := config.AppConfig.AuthToken

		if token != expectedToken {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid authorization token"})
			c.Abort()
			return
		}

		c.Next()
	}
}

func RateLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := getClientIP(c.Request)
		ipLimiter := getIPLimiter(ip)

		if !ipLimiter.Allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "rate limit exceeded for IP"})
			c.Abort()
			return
		}

		authHeader := c.GetHeader("Authorization")
		if authHeader != "" {
			parts := strings.Split(authHeader, " ")
			if len(parts) == 2 {
				tokenLimiter := getTokenLimiter(parts[1])
				if !tokenLimiter.Allow() {
					c.JSON(http.StatusTooManyRequests, gin.H{"error": "rate limit exceeded for token"})
					c.Abort()
					return
				}
			}
		}

		c.Next()
	}
}

func SessionMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		sessionToken := c.GetHeader("X-Session-Token")
		if sessionToken == "" {
			sessionToken = c.Query("session_token")
		}

		if sessionToken == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "missing session token"})
			c.Abort()
			return
		}

		walletID, valid := wallet.GetStore().ValidateSession(sessionToken)
		if !valid {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired session"})
			c.Abort()
			return
		}

		c.Set("wallet_id", walletID)
		c.Set("session_token", sessionToken)
		c.Next()
	}
}

func getClientIP(r *http.Request) string {
	xForwardedFor := r.Header.Get("X-Forwarded-For")
	if xForwardedFor != "" {
		parts := strings.Split(xForwardedFor, ",")
		if len(parts) > 0 {
			ip := strings.TrimSpace(parts[0])
			if net.ParseIP(ip) != nil {
				return ip
			}
		}
	}

	xRealIP := r.Header.Get("X-Real-IP")
	if xRealIP != "" && net.ParseIP(xRealIP) != nil {
		return xRealIP
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func CheckTransactionLimit(coinType string, amount float64) bool {
	cfg := config.AppConfig

	switch strings.ToUpper(coinType) {
	case "BTC":
		return amount <= cfg.MaxTxAmountBTC
	case "ETH":
		return amount <= cfg.MaxTxAmountETH
	default:
		return false
	}
}
