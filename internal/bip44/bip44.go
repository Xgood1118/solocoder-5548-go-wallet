package bip44

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/solocoder/crypto-wallet/internal/bip32"
	"golang.org/x/crypto/ripemd160"
)

const (
	Purpose = 44

	CoinTypeBTC = 0
	CoinTypeETH = 60

	ChangeExternal = 0
	ChangeInternal = 1
)

type CoinType uint32

type Path struct {
	Purpose    uint32
	CoinType   uint32
	Account    uint32
	Change     uint32
	AddressIdx uint32
}

type DerivedAccount struct {
	Path        Path
	PathStr     string
	CoinType    string
	AccountName string
	Address     string
	PublicKey   []byte
	PrivateKey  []byte
}

func (c CoinType) String() string {
	switch uint32(c) {
	case CoinTypeBTC:
		return "BTC"
	case CoinTypeETH:
		return "ETH"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", c)
	}
}

func ParsePath(pathStr string) (*Path, error) {
	parts := strings.Split(pathStr, "/")
	if len(parts) == 0 || parts[0] != "m" {
		return nil, fmt.Errorf("path must start with 'm/'")
	}

	parts = parts[1:]
	if len(parts) < 5 {
		return nil, fmt.Errorf("invalid BIP-44 path length")
	}

	p := &Path{}

	purpose, err := parsePathComponent(parts[0], true)
	if err != nil {
		return nil, fmt.Errorf("invalid purpose: %w", err)
	}
	p.Purpose = purpose

	coinType, err := parsePathComponent(parts[1], true)
	if err != nil {
		return nil, fmt.Errorf("invalid coin_type: %w", err)
	}
	p.CoinType = coinType

	account, err := parsePathComponent(parts[2], true)
	if err != nil {
		return nil, fmt.Errorf("invalid account: %w", err)
	}
	p.Account = account

	change, err := parsePathComponent(parts[3], false)
	if err != nil {
		return nil, fmt.Errorf("invalid change: %w", err)
	}
	p.Change = change

	addressIdx, err := parsePathComponent(parts[4], false)
	if err != nil {
		return nil, fmt.Errorf("invalid address_index: %w", err)
	}
	p.AddressIdx = addressIdx

	return p, nil
}

func parsePathComponent(comp string, hardened bool) (uint32, error) {
	comp = strings.TrimSpace(comp)
	isHardened := strings.HasSuffix(comp, "'")

	if hardened && !isHardened {
		return 0, fmt.Errorf("component must be hardened (use ' suffix)")
	}

	numStr := comp
	if isHardened {
		numStr = comp[:len(comp)-1]
	}

	val, err := strconv.ParseUint(numStr, 10, 32)
	if err != nil {
		return 0, err
	}

	idx := uint32(val)
	if isHardened {
		idx |= bip32.HardenedKeyStart
	}

	return idx, nil
}

func (p *Path) String() string {
	return fmt.Sprintf("m/%d'/%d'/%d'/%d/%d",
		p.Purpose&^bip32.HardenedKeyStart,
		p.CoinType&^bip32.HardenedKeyStart,
		p.Account&^bip32.HardenedKeyStart,
		p.Change,
		p.AddressIdx)
}

func (p *Path) ToIndices() []uint32 {
	return []uint32{
		p.Purpose,
		p.CoinType,
		p.Account,
		p.Change,
		p.AddressIdx,
	}
}

func NewBTCPath(account uint32, addressIdx uint32) Path {
	return Path{
		Purpose:    bip32.Harden(Purpose),
		CoinType:   bip32.Harden(CoinTypeBTC),
		Account:    bip32.Harden(account),
		Change:     ChangeExternal,
		AddressIdx: addressIdx,
	}
}

func NewETHPath(account uint32, addressIdx uint32) Path {
	return Path{
		Purpose:    bip32.Harden(Purpose),
		CoinType:   bip32.Harden(CoinTypeETH),
		Account:    bip32.Harden(account),
		Change:     ChangeExternal,
		AddressIdx: addressIdx,
	}
}

func DerivePath(masterKey *bip32.ExtendedKey, path Path) (*bip32.ExtendedKey, error) {
	return masterKey.DerivePath(path.ToIndices())
}

type AccountInfo struct {
	Chain      string
	AccountIdx uint32
	Addresses  []AddressInfo
}

type AddressInfo struct {
	Index   uint32
	Address string
	Path    string
}

func GenerateBTCAccounts(masterKey *bip32.ExtendedKey, numAccounts uint32, addressesPerAccount uint32) ([]AccountInfo, error) {
	accounts := make([]AccountInfo, 0, numAccounts)

	for accIdx := uint32(0); accIdx < numAccounts; accIdx++ {
		addresses := make([]AddressInfo, 0, addressesPerAccount)

		for addrIdx := uint32(0); addrIdx < addressesPerAccount; addrIdx++ {
			path := NewBTCPath(accIdx, addrIdx)
			key, err := DerivePath(masterKey, path)
			if err != nil {
				return nil, fmt.Errorf("failed to derive BTC account %d address %d: %w", accIdx, addrIdx, err)
			}

			address, err := btcPublicKeyToAddress(key)
			if err != nil {
				return nil, fmt.Errorf("failed to generate BTC address: %w", err)
			}

			addresses = append(addresses, AddressInfo{
				Index:   addrIdx,
				Address: address,
				Path:    path.String(),
			})
		}

		accounts = append(accounts, AccountInfo{
			Chain:      "BTC",
			AccountIdx: accIdx,
			Addresses:  addresses,
		})
	}

	return accounts, nil
}

func GenerateETHAccounts(masterKey *bip32.ExtendedKey, numAccounts uint32, addressesPerAccount uint32) ([]AccountInfo, error) {
	accounts := make([]AccountInfo, 0, numAccounts)

	for accIdx := uint32(0); accIdx < numAccounts; accIdx++ {
		addresses := make([]AddressInfo, 0, addressesPerAccount)

		for addrIdx := uint32(0); addrIdx < addressesPerAccount; addrIdx++ {
			path := NewETHPath(accIdx, addrIdx)
			key, err := DerivePath(masterKey, path)
			if err != nil {
				return nil, fmt.Errorf("failed to derive ETH account %d address %d: %w", accIdx, addrIdx, err)
			}

			address, err := ethPublicKeyToAddress(key)
			if err != nil {
				return nil, fmt.Errorf("failed to generate ETH address: %w", err)
			}

			addresses = append(addresses, AddressInfo{
				Index:   addrIdx,
				Address: address,
				Path:    path.String(),
			})
		}

		accounts = append(accounts, AccountInfo{
			Chain:      "ETH",
			AccountIdx: accIdx,
			Addresses:  addresses,
		})
	}

	return accounts, nil
}

func btcPublicKeyToAddress(key *bip32.ExtendedKey) (string, error) {
	pubKey, err := key.PublicKey()
	if err != nil {
		return "", err
	}

	hash1 := sha256Hash(pubKey)
	hash2 := ripemd160Hash(hash1)

	version := byte(0x6f)
	payload := append([]byte{version}, hash2...)

	checksum := sha256Hash(sha256Hash(payload))[:4]

	fullPayload := append(payload, checksum...)

	return base58Encode(fullPayload), nil
}

func ethPublicKeyToAddress(key *bip32.ExtendedKey) (string, error) {
	pubKeyUncompressed, err := key.UncompressedPublicKey()
	if err != nil {
		return "", err
	}

	pubKeyBytes := pubKeyUncompressed[1:]

	hash := keccak256(pubKeyBytes)

	addressBytes := hash[12:]

	return "0x" + fmt.Sprintf("%x", addressBytes), nil
}

func keccak256(data []byte) []byte {
	return crypto.Keccak256(data)
}

func sha256Hash(data []byte) []byte {
	hash := sha256.Sum256(data)
	return hash[:]
}

func ripemd160Hash(data []byte) []byte {
	h := ripemd160.New()
	h.Write(data)
	return h.Sum(nil)
}

var b58Alphabet = []byte("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

func base58Encode(input []byte) string {
	x := new(big.Int).SetBytes(input)
	base := big.NewInt(58)
	zero := big.NewInt(0)
	mod := &big.Int{}

	var result []byte
	for x.Cmp(zero) != 0 {
		x.DivMod(x, base, mod)
		result = append(result, b58Alphabet[mod.Int64()])
	}

	for _, b := range input {
		if b == 0x00 {
			result = append(result, b58Alphabet[0])
		} else {
			break
		}
	}

	for i, j := 0, len(result)-1; i < j; i, j = i+1, j-1 {
		result[i], result[j] = result[j], result[i]
	}

	return string(result)
}
