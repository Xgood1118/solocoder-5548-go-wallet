package config

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Port            string
	BTC_RPC_URL     string
	BTC_RPC_USER    string
	BTC_RPC_PASS    string
	ETH_RPC_URL     string
	AuthToken       string
	Testnet         bool
	MaxTxAmountBTC  float64
	MaxTxAmountETH  float64
	RateLimitIP     int
	RateLimitToken  int
	RateLimitWindow int
}

var AppConfig *Config

func Load() {
	authToken := os.Getenv("AUTH_TOKEN")
	if authToken == "" {
		authToken = generateRandomToken()
		os.Setenv("AUTH_TOKEN", authToken)
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "8350"
	}

	maxTxAmountBTC := 1.0
	if val := os.Getenv("MAX_TX_AMOUNT_BTC"); val != "" {
		if f, err := strconv.ParseFloat(val, 64); err == nil {
			maxTxAmountBTC = f
		}
	}

	maxTxAmountETH := 10.0
	if val := os.Getenv("MAX_TX_AMOUNT_ETH"); val != "" {
		if f, err := strconv.ParseFloat(val, 64); err == nil {
			maxTxAmountETH = f
		}
	}

	rateLimitIP := 100
	if val := os.Getenv("RATE_LIMIT_IP"); val != "" {
		if i, err := strconv.Atoi(val); err == nil {
			rateLimitIP = i
		}
	}

	rateLimitToken := 1000
	if val := os.Getenv("RATE_LIMIT_TOKEN"); val != "" {
		if i, err := strconv.Atoi(val); err == nil {
			rateLimitToken = i
		}
	}

	rateLimitWindow := 60
	if val := os.Getenv("RATE_LIMIT_WINDOW"); val != "" {
		if i, err := strconv.Atoi(val); err == nil {
			rateLimitWindow = i
		}
	}

	testnet := true
	if val := os.Getenv("TESTNET"); val != "" {
		testnet = strings.ToLower(val) != "false" && val != "0"
	}

	AppConfig = &Config{
		Port:            port,
		BTC_RPC_URL:     os.Getenv("BTC_RPC_URL"),
		BTC_RPC_USER:    os.Getenv("BTC_RPC_USER"),
		BTC_RPC_PASS:    os.Getenv("BTC_RPC_PASS"),
		ETH_RPC_URL:     os.Getenv("ETH_RPC_URL"),
		AuthToken:       authToken,
		Testnet:         testnet,
		MaxTxAmountBTC:  maxTxAmountBTC,
		MaxTxAmountETH:  maxTxAmountETH,
		RateLimitIP:     rateLimitIP,
		RateLimitToken:  rateLimitToken,
		RateLimitWindow: rateLimitWindow,
	}
}

func generateRandomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "sk_" + hex.EncodeToString(b)
}
