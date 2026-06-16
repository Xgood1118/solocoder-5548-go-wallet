package signing

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/ethereum/go-ethereum/crypto"
)

func PersonalSign(message []byte, privKeyBytes []byte) (string, error) {
	prefix := fmt.Sprintf("\x19Ethereum Signed Message:\n%d", len(message))
	fullMessage := append([]byte(prefix), message...)

	hash := crypto.Keccak256(fullMessage)

	privKey, err := crypto.ToECDSA(privKeyBytes)
	if err != nil {
		return "", fmt.Errorf("invalid private key: %w", err)
	}

	signature, err := crypto.Sign(hash, privKey)
	if err != nil {
		return "", fmt.Errorf("failed to sign: %w", err)
	}

	if signature[64] < 27 {
		signature[64] += 27
	}

	return "0x" + hex.EncodeToString(signature), nil
}

func PersonalVerify(message []byte, signatureHex string) (string, error) {
	signatureBytes, err := hex.DecodeString(strings.TrimPrefix(signatureHex, "0x"))
	if err != nil {
		return "", fmt.Errorf("invalid signature: %w", err)
	}

	if len(signatureBytes) != 65 {
		return "", fmt.Errorf("invalid signature length: %d", len(signatureBytes))
	}

	if signatureBytes[64] >= 27 {
		signatureBytes[64] -= 27
	}

	prefix := fmt.Sprintf("\x19Ethereum Signed Message:\n%d", len(message))
	fullMessage := append([]byte(prefix), message...)

	hash := crypto.Keccak256(fullMessage)

	pubKey, err := crypto.Ecrecover(hash, signatureBytes)
	if err != nil {
		return "", fmt.Errorf("failed to recover public key: %w", err)
	}

	address := crypto.Keccak256(pubKey[1:])[12:]
	return "0x" + hex.EncodeToString(address), nil
}

type MultisigWallet struct {
	PublicKey   []byte
	Address     string
	PublicKeys  [][]byte
	Required    int
	RedeemScript []byte
}

func SortPublicKeysBIP67(publicKeys [][]byte) [][]byte {
	sorted := make([][]byte, len(publicKeys))
	copy(sorted, publicKeys)

	sort.Slice(sorted, func(i, j int) bool {
		return bytes.Compare(sorted[i], sorted[j]) < 0
	})

	return sorted
}

func Create2Of3Multisig(pubKeys [][]byte) (*MultisigWallet, error) {
	if len(pubKeys) != 3 {
		return nil, fmt.Errorf("exactly 3 public keys required for 2-of-3 multisig")
	}

	sortedKeys := SortPublicKeysBIP67(pubKeys)

	script := buildMultisigRedeemScript(sortedKeys, 2)

	hash160 := crypto.Keccak256(script)
	address := "0x" + hex.EncodeToString(hash160[12:])

	aggregatedKey := aggregatePublicKeys(sortedKeys)

	return &MultisigWallet{
		PublicKey:    aggregatedKey,
		Address:      address,
		PublicKeys:   sortedKeys,
		Required:     2,
		RedeemScript: script,
	}, nil
}

func buildMultisigRedeemScript(pubKeys [][]byte, required int) []byte {
	var script []byte

	script = append(script, byte(0x50+required))

	for _, pubKey := range pubKeys {
		script = append(script, byte(len(pubKey)))
		script = append(script, pubKey...)
	}

	script = append(script, byte(0x50+len(pubKeys)))
	script = append(script, 0xae)

	return script
}

func aggregatePublicKeys(pubKeys [][]byte) []byte {
	curve := secp256k1.S256()
	var xSum, ySum *big.Int

	for i, pubKeyBytes := range pubKeys {
		pubKey, err := secp256k1.ParsePubKey(pubKeyBytes)
		if err != nil {
			continue
		}

		x, y := pubKey.X(), pubKey.Y()

		if i == 0 {
			xSum = new(big.Int).Set(x)
			ySum = new(big.Int).Set(y)
		} else {
			xSum, ySum = curve.Add(xSum, ySum, x, y)
		}
	}

	aggPubKey := make([]byte, 33)
	if ySum.Bit(0) == 0 {
		aggPubKey[0] = 0x02
	} else {
		aggPubKey[0] = 0x03
	}
	xBytes := xSum.Bytes()
	copy(aggPubKey[33-len(xBytes):], xBytes)

	return aggPubKey
}

func SignMessage(privKeyBytes []byte, message []byte) ([]byte, error) {
	privKey := secp256k1.PrivKeyFromBytes(privKeyBytes)

	hash := crypto.Keccak256(message)

	sig := ecdsa.Sign(privKey, hash)

	return sig.Serialize(), nil
}

func VerifySignature(pubKeyBytes []byte, message []byte, signature []byte) bool {
	pubKey, err := secp256k1.ParsePubKey(pubKeyBytes)
	if err != nil {
		return false
	}

	hash := crypto.Keccak256(message)

	sig, err := ecdsa.ParseDERSignature(signature)
	if err != nil {
		return false
	}

	return sig.Verify(hash, pubKey)
}

func GenerateRandomKey() ([]byte, error) {
	privKey, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	return privKey.Serialize(), nil
}

func PublicKeyFromPrivate(privKeyBytes []byte) ([]byte, error) {
	privKey := secp256k1.PrivKeyFromBytes(privKeyBytes)
	pubKey := privKey.PubKey()
	return pubKey.SerializeCompressed(), nil
}

func DeriveChildKey(privKeyBytes []byte, chainCode []byte, index uint32) ([]byte, []byte, error) {
	privKeyInt := new(big.Int).SetBytes(privKeyBytes)

	var data []byte
	if index >= 0x80000000 {
		data = make([]byte, 37)
		data[0] = 0x00
		copy(data[1:33], privKeyBytes)
		data[33] = byte(index >> 24)
		data[34] = byte(index >> 16)
		data[35] = byte(index >> 8)
		data[36] = byte(index)
	} else {
		pubKeyBytes, err := PublicKeyFromPrivate(privKeyBytes)
		if err != nil {
			return nil, nil, err
		}
		data = make([]byte, 37)
		copy(data[:33], pubKeyBytes)
		data[33] = byte(index >> 24)
		data[34] = byte(index >> 16)
		data[35] = byte(index >> 8)
		data[36] = byte(index)
	}

	h := hmacSHA512(chainCode, data)

	left := h[:32]
	right := h[32:]

	leftInt := new(big.Int).SetBytes(left)

	secp256k1Order, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)

	newKeyInt := new(big.Int).Add(leftInt, privKeyInt)
	newKeyInt.Mod(newKeyInt, secp256k1Order)

	if newKeyInt.Sign() == 0 {
		return DeriveChildKey(privKeyBytes, chainCode, index+1)
	}

	newKeyBytes := newKeyInt.Bytes()
	if len(newKeyBytes) < 32 {
		padded := make([]byte, 32)
		copy(padded[32-len(newKeyBytes):], newKeyBytes)
		newKeyBytes = padded
	}

	return newKeyBytes, right, nil
}

func hmacSHA512(key, data []byte) []byte {
	mac := hmac.New(sha512.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func SecureRandomBytes(length int) ([]byte, error) {
	b := make([]byte, length)
	_, err := rand.Read(b)
	return b, err
}

func ZeroBytes(b []byte) {
	for i := 0; i < len(b); i++ {
		b[i] = 0
	}
}
