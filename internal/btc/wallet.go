package btc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/solocoder/crypto-wallet/internal/config"
)

type UTXO struct {
	TxID   string  `json:"txid"`
	Vout   uint32  `json:"vout"`
	Amount float64 `json:"amount"`
	Script string `json:"scriptPubKey"`
}

type FeeLevel string

const (
	FeeLow    FeeLevel = "low"
	FeeMedium FeeLevel = "medium"
	FeeHigh   FeeLevel = "high"
)

type FeeEstimate struct {
	Low    float64 `json:"low"`
	Medium float64 `json:"medium"`
	High   float64 `json:"high"`
}

var netParams = &chaincfg.TestNet3Params

func InitNetParams() {
	if config.AppConfig != nil && !config.AppConfig.Testnet {
		netParams = &chaincfg.MainNetParams
	}
}

func SelectUTXOs(utxos []UTXO, targetAmount float64) ([]UTXO, float64, error) {
	sort.Slice(utxos, func(i, j int) bool {
		return utxos[i].Amount > utxos[j].Amount
	})

	var selected []UTXO
	var total float64

	for _, utxo := range utxos {
		selected = append(selected, utxo)
		total += utxo.Amount

		if total >= targetAmount {
			break
		}
	}

	if total < targetAmount {
		return nil, 0, fmt.Errorf("insufficient balance: have %.8f, need %.8f", total, targetAmount)
	}

	return selected, total, nil
}

func EstimateFee(level FeeLevel) float64 {
	fees := map[FeeLevel]float64{
		FeeLow:    1.0,
		FeeMedium: 5.0,
		FeeHigh:   10.0,
	}

	if f, ok := fees[level]; ok {
		return f
	}
	return 5.0
}

func CalculateFee(txSize int, satPerByte float64) float64 {
	feeSats := float64(txSize) * satPerByte
	return feeSats / 1e8
}

func BuildAndSignTransaction(
	privKeyBytes []byte,
	utxos []UTXO,
	toAddress string,
	amount float64,
	changeAddress string,
	feePerByte float64,
) (string, error) {
	privKey, _ := btcec.PrivKeyFromBytes(privKeyBytes)

	amountSats := int64(amount * 1e8)

	var selectedUTXOs []UTXO
	var totalSats int64

	sortedUTXOs := make([]UTXO, len(utxos))
	copy(sortedUTXOs, utxos)
	sort.Slice(sortedUTXOs, func(i, j int) bool {
		return sortedUTXOs[i].Amount > sortedUTXOs[j].Amount
	})

	for _, utxo := range sortedUTXOs {
		selectedUTXOs = append(selectedUTXOs, utxo)
		totalSats += int64(utxo.Amount * 1e8)

		estimatedSize := estimateTxSize(len(selectedUTXOs), 2)
		estimatedFee := int64(float64(estimatedSize) * feePerByte)

		if totalSats >= amountSats+estimatedFee {
			break
		}
	}

	estimatedSize := estimateTxSize(len(selectedUTXOs), 2)
	feeSats := int64(float64(estimatedSize) * feePerByte)

	if totalSats < amountSats+feeSats {
		return "", fmt.Errorf("insufficient funds")
	}

	changeSats := totalSats - amountSats - feeSats

	tx := wire.NewMsgTx(wire.TxVersion)

	for _, utxo := range selectedUTXOs {
		txHash, err := chainhash.NewHashFromStr(utxo.TxID)
		if err != nil {
			return "", fmt.Errorf("invalid txid: %w", err)
		}

		outPoint := wire.NewOutPoint(txHash, utxo.Vout)
		txIn := wire.NewTxIn(outPoint, nil, nil)
		tx.AddTxIn(txIn)
	}

	toAddr, err := btcutil.DecodeAddress(toAddress, netParams)
	if err != nil {
		return "", fmt.Errorf("invalid to address: %w", err)
	}

	toScript, err := txscript.PayToAddrScript(toAddr)
	if err != nil {
		return "", fmt.Errorf("failed to create to script: %w", err)
	}

	tx.AddTxOut(wire.NewTxOut(amountSats, toScript))

	if changeSats > 0 {
		changeAddr, err := btcutil.DecodeAddress(changeAddress, netParams)
		if err != nil {
			return "", fmt.Errorf("invalid change address: %w", err)
		}

		changeScript, err := txscript.PayToAddrScript(changeAddr)
		if err != nil {
			return "", fmt.Errorf("failed to create change script: %w", err)
		}

		tx.AddTxOut(wire.NewTxOut(changeSats, changeScript))
	}

	for i, utxo := range selectedUTXOs {
		scriptBytes, err := hex.DecodeString(utxo.Script)
		if err != nil {
			return "", fmt.Errorf("invalid script: %w", err)
		}

		sigScript, err := txscript.SignatureScript(
			tx,
			i,
			scriptBytes,
			txscript.SigHashAll,
			privKey,
			true,
		)
		if err != nil {
			return "", fmt.Errorf("failed to sign: %w", err)
		}

		tx.TxIn[i].SignatureScript = sigScript
	}

	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		return "", fmt.Errorf("failed to serialize: %w", err)
	}

	return hex.EncodeToString(buf.Bytes()), nil
}

func estimateTxSize(numInputs int, numOutputs int) int {
	return 10 + numInputs*148 + numOutputs*34
}

type RPCRequest struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      int           `json:"id"`
	Method  string        `json:"method"`
	Params  []interface{} `json:"params"`
}

type RPCResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func CallRPC(method string, params []interface{}) ([]byte, error) {
	cfg := config.AppConfig
	if cfg.BTC_RPC_URL == "" {
		return nil, fmt.Errorf("BTC RPC URL not configured")
	}

	req := RPCRequest{
		JSONRPC: "1.0",
		ID:      int(time.Now().Unix()),
		Method:  method,
		Params:  params,
	}

	reqBody, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequest("POST", cfg.BTC_RPC_URL, bytes.NewBuffer(reqBody))
	if err != nil {
		return nil, err
	}

	httpReq.SetBasicAuth(cfg.BTC_RPC_USER, cfg.BTC_RPC_PASS)
	httpReq.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var rpcResp RPCResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		return nil, err
	}

	if rpcResp.Error != nil {
		return nil, fmt.Errorf("RPC error: %s", rpcResp.Error.Message)
	}

	return rpcResp.Result, nil
}

func GetBalance(address string) (float64, error) {
	result, err := CallRPC("getreceivedbyaddress", []interface{}{address, 0})
	if err != nil {
		return 0, err
	}

	var balance float64
	if err := json.Unmarshal(result, &balance); err != nil {
		return 0, err
	}

	return balance, nil
}

func GetUTXOs(address string) ([]UTXO, error) {
	result, err := CallRPC("listunspent", []interface{}{0, 9999999, []string{address}})
	if err != nil {
		return nil, err
	}

	var utxos []UTXO
	if err := json.Unmarshal(result, &utxos); err != nil {
		return nil, err
	}

	return utxos, nil
}

func BroadcastTransaction(rawTx string) (string, error) {
	result, err := CallRPC("sendrawtransaction", []interface{}{rawTx})
	if err != nil {
		return "", err
	}

	var txHash string
	if err := json.Unmarshal(result, &txHash); err != nil {
		return "", err
	}

	return txHash, nil
}

func PublicKeyToAddress(pubKeyBytes []byte) (string, error) {
	pubKey, err := btcec.ParsePubKey(pubKeyBytes)
	if err != nil {
		return "", err
	}

	hash160 := btcutil.Hash160(pubKey.SerializeCompressed())
	addr, err := btcutil.NewAddressPubKeyHash(hash160, netParams)
	if err != nil {
		return "", err
	}

	return addr.EncodeAddress(), nil
}
