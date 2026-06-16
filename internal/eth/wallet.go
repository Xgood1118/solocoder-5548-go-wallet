package eth

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/solocoder/crypto-wallet/internal/config"
)

type ChainID int64

const (
	MainnetChainID ChainID = 1
	SepoliaChainID ChainID = 11155111
)

type FeeEstimate struct {
	MaxFeePerGas         *big.Int `json:"maxFeePerGas"`
	MaxPriorityFeePerGas *big.Int `json:"maxPriorityFeePerGas"`
}

type TokenBalance struct {
	Contract string  `json:"contract"`
	Symbol   string  `json:"symbol"`
	Decimals uint8   `json:"decimals"`
	Balance  float64 `json:"balance"`
	Raw      *big.Int `json:"raw"`
}

var chainID = SepoliaChainID

func InitChainID() {
	if config.AppConfig != nil && !config.AppConfig.Testnet {
		chainID = MainnetChainID
	}
}

func GetChainID() *big.Int {
	return big.NewInt(int64(chainID))
}

func PublicKeyToAddress(pubKeyBytes []byte) (common.Address, error) {
	if len(pubKeyBytes) == 33 {
		pubKey, err := crypto.DecompressPubkey(pubKeyBytes)
		if err != nil {
			return common.Address{}, err
		}
		return crypto.PubkeyToAddress(*pubKey), nil
	}

	if len(pubKeyBytes) == 65 {
		pubKey, err := crypto.UnmarshalPubkey(pubKeyBytes)
		if err != nil {
			return common.Address{}, err
		}
		return crypto.PubkeyToAddress(*pubKey), nil
	}

	return common.Address{}, fmt.Errorf("invalid public key length")
}

func GetBalance(ctx context.Context, address common.Address) (*big.Int, error) {
	result, err := CallRPC(ctx, "eth_getBalance", []interface{}{address.Hex(), "latest"})
	if err != nil {
		return nil, err
	}

	var hexBalance string
	if err := json.Unmarshal(result, &hexBalance); err != nil {
		return nil, err
	}

	balance := new(big.Int)
	balance.SetString(strings.TrimPrefix(hexBalance, "0x"), 16)

	return balance, nil
}

func GetERC20Balance(ctx context.Context, address common.Address, contract common.Address) (*big.Int, error) {
	balanceOfSig := crypto.Keccak256Hash([]byte("balanceOf(address)")).Bytes()[:4]

	var paddedAddress [32]byte
	copy(paddedAddress[12:], address.Bytes())

	data := append(balanceOfSig, paddedAddress[:]...)

	result, err := CallRPC(ctx, "eth_call", []interface{}{
		map[string]interface{}{
			"to":   contract.Hex(),
			"data": "0x" + hex.EncodeToString(data),
		},
		"latest",
	})
	if err != nil {
		return nil, err
	}

	var hexResult string
	if err := json.Unmarshal(result, &hexResult); err != nil {
		return nil, err
	}

	balance := new(big.Int)
	balance.SetString(strings.TrimPrefix(hexResult, "0x"), 16)

	return balance, nil
}

func EstimateGasFees(ctx context.Context) (*FeeEstimate, error) {
	blockResult, err := CallRPC(ctx, "eth_getBlockByNumber", []interface{}{"latest", false})
	if err != nil {
		return nil, err
	}

	var block struct {
		BaseFeePerGas string `json:"baseFeePerGas"`
	}
	if err := json.Unmarshal(blockResult, &block); err != nil {
		return nil, err
	}

	baseFee := new(big.Int)
	baseFee.SetString(strings.TrimPrefix(block.BaseFeePerGas, "0x"), 16)

	priorityFeeResult, err := CallRPC(ctx, "eth_maxPriorityFeePerGas", []interface{}{})
	if err != nil {
		priorityFee := new(big.Int).Mul(big.NewInt(1), big.NewInt(1e9))
		maxFee := new(big.Int).Add(baseFee, priorityFee)
		return &FeeEstimate{
			MaxFeePerGas:         maxFee,
			MaxPriorityFeePerGas: priorityFee,
		}, nil
	}

	var priorityFeeHex string
	if err := json.Unmarshal(priorityFeeResult, &priorityFeeHex); err != nil {
		priorityFee := new(big.Int).Mul(big.NewInt(1), big.NewInt(1e9))
		maxFee := new(big.Int).Add(baseFee, priorityFee)
		return &FeeEstimate{
			MaxFeePerGas:         maxFee,
			MaxPriorityFeePerGas: priorityFee,
		}, nil
	}

	priorityFee := new(big.Int)
	priorityFee.SetString(strings.TrimPrefix(priorityFeeHex, "0x"), 16)

	maxFee := new(big.Int).Add(baseFee, priorityFee)

	return &FeeEstimate{
		MaxFeePerGas:         maxFee,
		MaxPriorityFeePerGas: priorityFee,
	}, nil
}

func GetNonce(ctx context.Context, address common.Address) (uint64, error) {
	result, err := CallRPC(ctx, "eth_getTransactionCount", []interface{}{address.Hex(), "pending"})
	if err != nil {
		return 0, err
	}

	var hexNonce string
	if err := json.Unmarshal(result, &hexNonce); err != nil {
		return 0, err
	}

	nonce := new(big.Int)
	nonce.SetString(strings.TrimPrefix(hexNonce, "0x"), 16)

	return nonce.Uint64(), nil
}

func BuildAndSignTransaction(
	ctx context.Context,
	privKeyBytes []byte,
	to common.Address,
	amount *big.Int,
	data []byte,
	feeLevel string,
) (string, error) {
	privKey, err := crypto.ToECDSA(privKeyBytes)
	if err != nil {
		return "", fmt.Errorf("invalid private key: %w", err)
	}

	from := crypto.PubkeyToAddress(privKey.PublicKey)

	nonce, err := GetNonce(ctx, from)
	if err != nil {
		return "", fmt.Errorf("failed to get nonce: %w", err)
	}

	fees, err := EstimateGasFees(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to estimate fees: %w", err)
	}

	var maxFee, maxPriorityFee *big.Int
	switch strings.ToLower(feeLevel) {
	case "low":
		maxFee = new(big.Int).Div(fees.MaxFeePerGas, big.NewInt(2))
		maxPriorityFee = new(big.Int).Div(fees.MaxPriorityFeePerGas, big.NewInt(2))
	case "high":
		maxFee = new(big.Int).Mul(fees.MaxFeePerGas, big.NewInt(2))
		maxPriorityFee = new(big.Int).Mul(fees.MaxPriorityFeePerGas, big.NewInt(2))
	default:
		maxFee = fees.MaxFeePerGas
		maxPriorityFee = fees.MaxPriorityFeePerGas
	}

	gasLimit := uint64(21000)
	if len(data) > 0 {
		gasLimit = uint64(100000)
	}

	tx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   GetChainID(),
		Nonce:     nonce,
		GasFeeCap: maxFee,
		GasTipCap: maxPriorityFee,
		Gas:       gasLimit,
		To:        &to,
		Value:     amount,
		Data:      data,
	})

	signer := types.LatestSignerForChainID(GetChainID())
	signedTx, err := types.SignTx(tx, signer, privKey)
	if err != nil {
		return "", fmt.Errorf("failed to sign: %w", err)
	}

	var buf bytes.Buffer
	if err := signedTx.EncodeRLP(&buf); err != nil {
		return "", fmt.Errorf("failed to encode: %w", err)
	}

	return hex.EncodeToString(buf.Bytes()), nil
}

func BroadcastTransaction(ctx context.Context, rawTx string) (string, error) {
	result, err := CallRPC(ctx, "eth_sendRawTransaction", []interface{}{"0x" + rawTx})
	if err != nil {
		return "", err
	}

	var txHash string
	if err := json.Unmarshal(result, &txHash); err != nil {
		return "", err
	}

	return txHash, nil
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

var httpClient = &http.Client{
	Transport: &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100,
		IdleConnTimeout:     90 * time.Second,
	},
	Timeout: 30 * time.Second,
}

func CallRPC(ctx context.Context, method string, params []interface{}) (json.RawMessage, error) {
	cfg := config.AppConfig
	if cfg.ETH_RPC_URL == "" {
		return nil, fmt.Errorf("ETH RPC URL not configured")
	}

	req := RPCRequest{
		JSONRPC: "2.0",
		ID:      int(time.Now().UnixNano()),
		Method:  method,
		Params:  params,
	}

	reqBody, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", cfg.ETH_RPC_URL, bytes.NewBuffer(reqBody))
	if err != nil {
		return nil, err
	}

	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(httpReq)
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

type BatchResult struct {
	Index  int
	Result json.RawMessage
	Error  error
}

func BatchCallRPC(ctx context.Context, requests []RPCRequest) []BatchResult {
	results := make([]BatchResult, len(requests))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 20)

	for i, req := range requests {
		wg.Add(1)
		sem <- struct{}{}

		go func(idx int, r RPCRequest) {
			defer wg.Done()
			defer func() { <-sem }()

			result, err := CallRPC(ctx, r.Method, r.Params)
			results[idx] = BatchResult{
				Index:  idx,
				Result: result,
				Error:  err,
			}
		}(i, req)
	}

	wg.Wait()
	return results
}

func BatchGetBalances(ctx context.Context, addresses []common.Address) (map[common.Address]*big.Int, error) {
	requests := make([]RPCRequest, len(addresses))
	for i, addr := range addresses {
		requests[i] = RPCRequest{
			JSONRPC: "2.0",
			ID:      i,
			Method:  "eth_getBalance",
			Params:  []interface{}{addr.Hex(), "latest"},
		}
	}

	results := BatchCallRPC(ctx, requests)

	balances := make(map[common.Address]*big.Int)
	for _, r := range results {
		if r.Error != nil {
			continue
		}

		var hexBalance string
		if err := json.Unmarshal(r.Result, &hexBalance); err != nil {
			continue
		}

		balance := new(big.Int)
		balance.SetString(strings.TrimPrefix(hexBalance, "0x"), 16)
		balances[addresses[r.Index]] = balance
	}

	return balances, nil
}

func GetBlockNumber(ctx context.Context) (uint64, error) {
	result, err := CallRPC(ctx, "eth_blockNumber", []interface{}{})
	if err != nil {
		return 0, err
	}

	var hexNum string
	if err := json.Unmarshal(result, &hexNum); err != nil {
		return 0, err
	}

	num := new(big.Int)
	num.SetString(strings.TrimPrefix(hexNum, "0x"), 16)

	return num.Uint64(), nil
}

func GetTransferLogs(ctx context.Context, fromBlock, toBlock uint64, address common.Address) ([]types.Log, error) {
	transferSig := crypto.Keccak256Hash([]byte("Transfer(address,address,uint256)"))

	query := ethereum.FilterQuery{
		FromBlock: new(big.Int).SetUint64(fromBlock),
		ToBlock:   new(big.Int).SetUint64(toBlock),
		Topics: [][]common.Hash{
			{transferSig},
		},
	}

	logs, err := filterLogs(ctx, query)
	if err != nil {
		return nil, err
	}

	var filteredLogs []types.Log
	for _, log := range logs {
		if len(log.Topics) >= 3 {
			from := common.BytesToAddress(log.Topics[1].Bytes()[12:])
			to := common.BytesToAddress(log.Topics[2].Bytes()[12:])

			if from == address || to == address {
				filteredLogs = append(filteredLogs, log)
			}
		}
	}

	return filteredLogs, nil
}

func filterLogs(ctx context.Context, query ethereum.FilterQuery) ([]types.Log, error) {
	params := map[string]interface{}{
		"fromBlock": "0x" + big.NewInt(int64(query.FromBlock.Int64())).Text(16),
		"toBlock":   "0x" + big.NewInt(int64(query.ToBlock.Int64())).Text(16),
	}

	if len(query.Addresses) > 0 {
		addrs := make([]string, len(query.Addresses))
		for i, addr := range query.Addresses {
			addrs[i] = addr.Hex()
		}
		params["address"] = addrs
	}

	if len(query.Topics) > 0 {
		topics := make([]interface{}, len(query.Topics))
		for i, t := range query.Topics {
			if len(t) > 0 {
				topicStrs := make([]string, len(t))
				for j, h := range t {
					topicStrs[j] = h.Hex()
				}
				topics[i] = topicStrs
			} else {
				topics[i] = nil
			}
		}
		params["topics"] = topics
	}

	result, err := CallRPC(ctx, "eth_getLogs", []interface{}{params})
	if err != nil {
		return nil, err
	}

	var logs []types.Log
	if err := json.Unmarshal(result, &logs); err != nil {
		return nil, err
	}

	return logs, nil
}

func WeiToEther(wei *big.Int) float64 {
	ether := new(big.Float).SetInt(wei)
	divisor := new(big.Float).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil))
	result, _ := new(big.Float).Quo(ether, divisor).Float64()
	return result
}

func EtherToWei(ether float64) *big.Int {
	etherFloat := new(big.Float).SetFloat64(ether)
	multiplier := new(big.Float).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil))
	weiFloat := new(big.Float).Mul(etherFloat, multiplier)
	wei, _ := weiFloat.Int(nil)
	return wei
}
