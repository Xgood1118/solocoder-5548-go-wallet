package main

import (
	"fmt"
	"log"

	"github.com/gin-gonic/gin"
	"github.com/solocoder/crypto-wallet/internal/api"
	"github.com/solocoder/crypto-wallet/internal/btc"
	"github.com/solocoder/crypto-wallet/internal/config"
	"github.com/solocoder/crypto-wallet/internal/eth"
)

func main() {
	config.Load()
	btc.InitNetParams()
	eth.InitChainID()

	fmt.Println("========================================")
	fmt.Println("  Crypto Wallet API Server")
	fmt.Println("========================================")
	fmt.Printf("  Port:         %s\n", config.AppConfig.Port)
	fmt.Printf("  Auth Token:   %s\n", config.AppConfig.AuthToken)
	fmt.Printf("  Testnet:      %v\n", config.AppConfig.Testnet)
	fmt.Printf("  BTC RPC:      %s\n", config.AppConfig.BTC_RPC_URL)
	fmt.Printf("  ETH RPC:      %s\n", config.AppConfig.ETH_RPC_URL)
	fmt.Printf("  Max BTC TX:   %.8f\n", config.AppConfig.MaxTxAmountBTC)
	fmt.Printf("  Max ETH TX:   %.4f\n", config.AppConfig.MaxTxAmountETH)
	fmt.Println("========================================")
	fmt.Println("  WARNING: Private keys are stored")
	fmt.Println("  only in memory and will be lost on")
	fmt.Println("  server restart.")
	fmt.Println("========================================")

	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()

	r.Use(func(c *gin.Context) {
		c.Writer.Header().Set("X-Content-Type-Options", "nosniff")
		c.Writer.Header().Set("X-Frame-Options", "DENY")
		c.Writer.Header().Set("Content-Security-Policy", "default-src 'self'")
		c.Next()
	})

	api.SetupRoutes(r)

	addr := fmt.Sprintf(":%s", config.AppConfig.Port)
	log.Printf("Server starting on %s", addr)
	if err := r.Run(addr); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}
