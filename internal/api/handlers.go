package api

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/gin-gonic/gin"
	"github.com/solocoder/crypto-wallet/internal/btc"
	"github.com/solocoder/crypto-wallet/internal/eth"
	"github.com/solocoder/crypto-wallet/internal/security"
	"github.com/solocoder/crypto-wallet/internal/signing"
	"github.com/solocoder/crypto-wallet/internal/wallet"
)

type CreateWalletRequest struct {
	NumAccounts        uint32 `json:"num_accounts" binding:"min=1,max=10"`
	AddressesPerAccount uint32 `json:"addresses_per_account" binding:"min=1,max=20"`
}

type ImportWalletRequest struct {
	Mnemonic           []string `json:"mnemonic" binding:"required,len=12"`
	Passphrase         string   `json:"passphrase"`
	NumAccounts        uint32   `json:"num_accounts" binding:"min=1,max=10"`
	AddressesPerAccount uint32 `json:"addresses_per_account" binding:"min=1,max=20"`
}

type VerifyChallengeRequest struct {
	Positions []int    `json:"positions" binding:"required"`
	Response  []string `json:"response" binding:"required"`
}

type SignMessageRequest struct {
	Message string `json:"message" binding:"required"`
	Path    string `json:"path" binding:"required"`
}

type VerifyMessageRequest struct {
	Message   string `json:"message" binding:"required"`
	Signature string `json:"signature" binding:"required"`
}

type BTCTransactionRequest struct {
	FromAddress   string  `json:"from_address" binding:"required"`
	ToAddress     string  `json:"to_address" binding:"required"`
	Amount        float64 `json:"amount" binding:"required,min=0"`
	FeeLevel      string  `json:"fee_level" binding:"required,oneof=low medium high"`
	ChangeAddress string  `json:"change_address"`
}

type ETHTransactionRequest struct {
	FromAddress string  `json:"from_address" binding:"required"`
	ToAddress   string  `json:"to_address" binding:"required"`
	Amount      float64 `json:"amount" binding:"required,min=0"`
	FeeLevel    string  `json:"fee_level" binding:"required,oneof=low medium high"`
	Data        string  `json:"data"`
}

type MultisigRequest struct {
	PublicKeys []string `json:"public_keys" binding:"required,len=3"`
}

func CreateWallet(c *gin.Context) {
	var req CreateWalletRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.NumAccounts == 0 {
		req.NumAccounts = 1
	}
	if req.AddressesPerAccount == 0 {
		req.AddressesPerAccount = 1
	}

	w, err := wallet.GetStore().CreateWallet(req.NumAccounts, req.AddressesPerAccount)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	challenge, err := wallet.GetStore().GenerateChallenge(w.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"wallet_id": w.ID,
		"mnemonic":  w.Mnemonic,
		"verification": gin.H{
			"positions": challenge.Positions,
			"words":     challenge.Words,
		},
	})
}

func ImportWallet(c *gin.Context) {
	var req ImportWalletRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.NumAccounts == 0 {
		req.NumAccounts = 1
	}
	if req.AddressesPerAccount == 0 {
		req.AddressesPerAccount = 1
	}

	w, err := wallet.GetStore().CreateWalletFromMnemonic(req.Mnemonic, req.Passphrase, req.NumAccounts, req.AddressesPerAccount)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	challenge, err := wallet.GetStore().GenerateChallenge(w.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"wallet_id": w.ID,
		"verification": gin.H{
			"positions": challenge.Positions,
			"words":     challenge.Words,
		},
	})
}

func GetVerificationChallenge(c *gin.Context) {
	walletID := c.Param("wallet_id")

	challenge, err := wallet.GetStore().GenerateChallenge(walletID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"positions": challenge.Positions,
		"words":     challenge.Words,
	})
}

func VerifyChallenge(c *gin.Context) {
	walletID := c.Param("wallet_id")

	var req VerifyChallengeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	verified := wallet.GetStore().VerifyChallenge(walletID, req.Positions, req.Response)
	if !verified {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "verification failed"})
		return
	}

	sessionToken, err := wallet.GetStore().CreateSession(walletID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"verified":      true,
		"session_token": sessionToken,
	})
}

func GetWallet(c *gin.Context) {
	walletID, _ := c.Get("wallet_id")
	w, exists := wallet.GetStore().GetWallet(walletID.(string))
	if !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "wallet not found"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"id":          w.ID,
		"created_at":  w.CreatedAt,
		"verified":    w.Verified,
		"btc_accounts": w.BTCAccounts,
		"eth_accounts": w.ETHAccounts,
	})
}

func GetBalances(c *gin.Context) {
	walletID, _ := c.Get("wallet_id")
	w, exists := wallet.GetStore().GetWallet(walletID.(string))
	if !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "wallet not found"})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var (
		btcBalances = make(map[string]float64)
		ethBalances = make(map[string]float64)
		erc20Balances = make(map[string]map[string]interface{})
		mu          sync.Mutex
		wg          sync.WaitGroup
	)

	for _, acc := range w.BTCAccounts {
		for _, addr := range acc.Addresses {
			wg.Add(1)
			go func(address string) {
				defer wg.Done()
				balance, err := btc.GetBalance(address)
				if err == nil {
					mu.Lock()
					btcBalances[address] = balance
					mu.Unlock()
				}
			}(addr.Address)
		}
	}

	ethAddresses := make([]common.Address, 0)
	for _, acc := range w.ETHAccounts {
		for _, addr := range acc.Addresses {
			ethAddresses = append(ethAddresses, common.HexToAddress(addr.Address))
		}
	}

	if len(ethAddresses) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			balances, err := eth.BatchGetBalances(ctx, ethAddresses)
			if err == nil {
				mu.Lock()
				for addr, bal := range balances {
					ethBalances[addr.Hex()] = eth.WeiToEther(bal)
				}
				mu.Unlock()
			}
		}()
	}

	wg.Wait()

	c.JSON(http.StatusOK, gin.H{
		"btc":   btcBalances,
		"eth":   ethBalances,
		"erc20": erc20Balances,
	})
}

func GetERC20Balance(c *gin.Context) {
	walletID, _ := c.Get("wallet_id")
	w, exists := wallet.GetStore().GetWallet(walletID.(string))
	if !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "wallet not found"})
		return
	}

	contract := c.Query("contract")
	if contract == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "contract address required"})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	contractAddr := common.HexToAddress(contract)
	balances := make(map[string]float64)

	for _, acc := range w.ETHAccounts {
		for _, addr := range acc.Addresses {
			balance, err := eth.GetERC20Balance(ctx, common.HexToAddress(addr.Address), contractAddr)
			if err == nil {
				balances[addr.Address] = eth.WeiToEther(balance)
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"contract": contract,
		"balances": balances,
	})
}

func SignMessage(c *gin.Context) {
	walletID, _ := c.Get("wallet_id")

	var req SignMessageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	keyEntry, exists := wallet.GetStore().GetPrivateKey(walletID.(string), req.Path)
	if !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "private key not found for path"})
		return
	}

	signature, err := signing.PersonalSign([]byte(req.Message), keyEntry.PrivateKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":   req.Message,
		"address":   keyEntry.Address,
		"signature": signature,
	})
}

func VerifyMessage(c *gin.Context) {
	var req VerifyMessageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	address, err := signing.PersonalVerify([]byte(req.Message), req.Signature)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"valid":           true,
		"recovered_address": address,
	})
}

func CreateBTCTransaction(c *gin.Context) {
	walletID, _ := c.Get("wallet_id")

	var req BTCTransactionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if !security.CheckTransactionLimit("BTC", req.Amount) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":           "amount exceeds limit",
			"requires_second_confirmation": true,
		})
		return
	}

	w, exists := wallet.GetStore().GetWallet(walletID.(string))
	if !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "wallet not found"})
		return
	}

	var keyEntry *wallet.PrivateKeyEntry
	for _, acc := range w.BTCAccounts {
		for _, addr := range acc.Addresses {
			if addr.Address == req.FromAddress {
				entry, ok := wallet.GetStore().GetPrivateKey(w.ID, addr.Path)
				if ok {
					keyEntry = entry
					break
				}
			}
		}
	}

	if keyEntry == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "from address not found in wallet"})
		return
	}

	utxos, err := btc.GetUTXOs(req.FromAddress)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to get UTXOs: %v", err)})
		return
	}

	feePerByte := btc.EstimateFee(btc.FeeLevel(req.FeeLevel))

	changeAddr := req.ChangeAddress
	if changeAddr == "" {
		changeAddr = req.FromAddress
	}

	rawTx, err := btc.BuildAndSignTransaction(
		keyEntry.PrivateKey,
		utxos,
		req.ToAddress,
		req.Amount,
		changeAddr,
		feePerByte,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"from":        req.FromAddress,
		"to":          req.ToAddress,
		"amount":      req.Amount,
		"fee_per_byte": feePerByte,
		"raw_tx":      rawTx,
		"needs_confirm": true,
	})
}

func BroadcastBTCTransaction(c *gin.Context) {
	var req struct {
		RawTx string `json:"raw_tx" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	txHash, err := btc.BroadcastTransaction(req.RawTx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"tx_hash": txHash,
		"success": true,
	})
}

func CreateETHTransaction(c *gin.Context) {
	walletID, _ := c.Get("wallet_id")

	var req ETHTransactionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if !security.CheckTransactionLimit("ETH", req.Amount) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":           "amount exceeds limit",
			"requires_second_confirmation": true,
		})
		return
	}

	w, exists := wallet.GetStore().GetWallet(walletID.(string))
	if !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "wallet not found"})
		return
	}

	var keyEntry *wallet.PrivateKeyEntry
	for _, acc := range w.ETHAccounts {
		for _, addr := range acc.Addresses {
			if strings.ToLower(addr.Address) == strings.ToLower(req.FromAddress) {
				entry, ok := wallet.GetStore().GetPrivateKey(w.ID, addr.Path)
				if ok {
					keyEntry = entry
					break
				}
			}
		}
	}

	if keyEntry == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "from address not found in wallet"})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var data []byte
	if req.Data != "" {
		var err error
		data, err = hex.DecodeString(strings.TrimPrefix(req.Data, "0x"))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid hex data"})
			return
		}
	}

	amount := eth.EtherToWei(req.Amount)
	toAddr := common.HexToAddress(req.ToAddress)

	rawTx, err := eth.BuildAndSignTransaction(
		ctx,
		keyEntry.PrivateKey,
		toAddr,
		amount,
		data,
		req.FeeLevel,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"from":     req.FromAddress,
		"to":       req.ToAddress,
		"amount":   req.Amount,
		"fee_level": req.FeeLevel,
		"raw_tx":   rawTx,
		"needs_confirm": true,
	})
}

func BroadcastETHTransaction(c *gin.Context) {
	var req struct {
		RawTx string `json:"raw_tx" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	txHash, err := eth.BroadcastTransaction(ctx, req.RawTx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"tx_hash": txHash,
		"success": true,
	})
}

func GetTransactionHistory(c *gin.Context) {
	walletID, _ := c.Get("wallet_id")
	w, exists := wallet.GetStore().GetWallet(walletID.(string))
	if !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "wallet not found"})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	blockNum, err := eth.GetBlockNumber(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	history := make([]map[string]interface{}, 0)
	fromBlock := uint64(0)
	if blockNum > 10000 {
		fromBlock = blockNum - 10000
	}

	for _, acc := range w.ETHAccounts {
		for _, addr := range acc.Addresses {
			logs, err := eth.GetTransferLogs(ctx, fromBlock, blockNum, common.HexToAddress(addr.Address))
			if err == nil {
				for _, log := range logs {
					if len(log.Topics) >= 3 {
						from := common.BytesToAddress(log.Topics[1].Bytes()[12:])
						to := common.BytesToAddress(log.Topics[2].Bytes()[12:])
						value := new(big.Int).SetBytes(log.Data)

						history = append(history, map[string]interface{}{
							"tx_hash":   log.TxHash.Hex(),
							"from":      from.Hex(),
							"to":        to.Hex(),
							"value":     eth.WeiToEther(value),
							"block":     log.BlockNumber,
							"contract":  log.Address.Hex(),
							"timestamp": time.Now().Unix(),
						})
					}
				}
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"current_block": blockNum,
		"transactions":  history,
	})
}

func CreateMultisig(c *gin.Context) {
	var req MultisigRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	pubKeys := make([][]byte, 3)
	for i, hexKey := range req.PublicKeys {
		keyBytes, err := hex.DecodeString(strings.TrimPrefix(hexKey, "0x"))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("invalid public key %d: %v", i, err)})
			return
		}
		pubKeys[i] = keyBytes
	}

	multisig, err := signing.Create2Of3Multisig(pubKeys)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"address":       multisig.Address,
		"public_key":    "0x" + hex.EncodeToString(multisig.PublicKey),
		"sorted_pubkeys": func() []string {
			keys := make([]string, len(multisig.PublicKeys))
			for i, k := range multisig.PublicKeys {
				keys[i] = "0x" + hex.EncodeToString(k)
			}
			return keys
		}(),
		"required_signatures": multisig.Required,
		"redeem_script":       "0x" + hex.EncodeToString(multisig.RedeemScript),
	})
}

func DeleteWallet(c *gin.Context) {
	walletID := c.Param("wallet_id")
	wallet.GetStore().DeleteWallet(walletID)
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

func HealthCheck(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":  "ok",
		"version": "1.0.0",
		"testnet": true,
	})
}

func SetupRoutes(r *gin.Engine) {
	api := r.Group("/api/v1")
	api.Use(security.AuthMiddleware())
	api.Use(security.RateLimitMiddleware())

	api.GET("/health", HealthCheck)

	api.POST("/wallets", CreateWallet)
	api.POST("/wallets/import", ImportWallet)
	api.GET("/wallets/:wallet_id/challenge", GetVerificationChallenge)
	api.POST("/wallets/:wallet_id/verify", VerifyChallenge)
	api.DELETE("/wallets/:wallet_id", DeleteWallet)

	auth := api.Group("")
	auth.Use(security.SessionMiddleware())

	auth.GET("/wallet", GetWallet)
	auth.GET("/balances", GetBalances)
	auth.GET("/balances/erc20", GetERC20Balance)
	auth.POST("/sign", SignMessage)
	api.POST("/verify", VerifyMessage)
	auth.POST("/transactions/btc", CreateBTCTransaction)
	api.POST("/transactions/btc/broadcast", BroadcastBTCTransaction)
	auth.POST("/transactions/eth", CreateETHTransaction)
	api.POST("/transactions/eth/broadcast", BroadcastETHTransaction)
	auth.GET("/transactions/history", GetTransactionHistory)
	api.POST("/multisig/2-of-3", CreateMultisig)
}
