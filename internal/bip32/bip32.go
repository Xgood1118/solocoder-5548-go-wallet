package bip32

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/ripemd160"
)

const (
	HardenedKeyStart = 0x80000000
	MaxDepth         = 255
)

var (
	secp256k1Order = func() *big.Int {
		order, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
		return order
	}()
)

type ExtendedKey struct {
	Key         []byte
	ChainCode   []byte
	Depth       byte
	ParentFP    []byte
	ChildNumber uint32
	IsPrivate   bool
}

func NewMasterKey(seed []byte) (*ExtendedKey, error) {
	if len(seed) < 16 || len(seed) > 64 {
		return nil, fmt.Errorf("seed length must be between 16 and 64 bytes")
	}

	mac := hmac.New(sha512.New, []byte("Bitcoin seed"))
	mac.Write(seed)
	sum := mac.Sum(nil)

	key := sum[:32]
	chainCode := sum[32:]

	keyInt := new(big.Int).SetBytes(key)
	if keyInt.Sign() == 0 || keyInt.Cmp(secp256k1Order) >= 0 {
		return nil, fmt.Errorf("invalid master key")
	}

	return &ExtendedKey{
		Key:         key,
		ChainCode:   chainCode,
		Depth:       0,
		ParentFP:    []byte{0x00, 0x00, 0x00, 0x00},
		ChildNumber: 0,
		IsPrivate:   true,
	}, nil
}

func (k *ExtendedKey) DeriveChild(index uint32) (*ExtendedKey, error) {
	if !k.IsPrivate {
		return nil, fmt.Errorf("cannot derive from public key")
	}

	if k.Depth >= MaxDepth {
		return nil, fmt.Errorf("max derivation depth reached")
	}

	var data []byte
	isHardened := index >= HardenedKeyStart

	if isHardened {
		data = make([]byte, 0, 37)
		data = append(data, 0x00)
		data = append(data, k.Key...)
		indexBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(indexBytes, index)
		data = append(data, indexBytes...)
	} else {
		pubKey, err := k.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("failed to get public key: %w", err)
		}
		data = make([]byte, 0, 37)
		data = append(data, pubKey...)
		indexBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(indexBytes, index)
		data = append(data, indexBytes...)
	}

	mac := hmac.New(sha512.New, k.ChainCode)
	mac.Write(data)
	sum := mac.Sum(nil)

	left := sum[:32]
	right := sum[32:]

	leftInt := new(big.Int).SetBytes(left)
	if leftInt.Cmp(secp256k1Order) >= 0 {
		return k.DeriveChild(index + 1)
	}

	keyInt := new(big.Int).SetBytes(k.Key)
	newKeyInt := new(big.Int).Add(leftInt, keyInt)
	newKeyInt.Mod(newKeyInt, secp256k1Order)

	if newKeyInt.Sign() == 0 {
		return k.DeriveChild(index + 1)
	}

	newKey := newKeyInt.Bytes()
	if len(newKey) < 32 {
		padded := make([]byte, 32)
		copy(padded[32-len(newKey):], newKey)
		newKey = padded
	}

	parentFP, err := k.fingerprint()
	if err != nil {
		return nil, err
	}

	return &ExtendedKey{
		Key:         newKey,
		ChainCode:   right,
		Depth:       k.Depth + 1,
		ParentFP:    parentFP,
		ChildNumber: index,
		IsPrivate:   true,
	}, nil
}

func (k *ExtendedKey) PublicKey() ([]byte, error) {
	privKey := secp256k1.PrivKeyFromBytes(k.Key)
	pubKey := privKey.PubKey()
	return pubKey.SerializeCompressed(), nil
}

func (k *ExtendedKey) UncompressedPublicKey() ([]byte, error) {
	privKey := secp256k1.PrivKeyFromBytes(k.Key)
	pubKey := privKey.PubKey()
	return pubKey.SerializeUncompressed(), nil
}

func (k *ExtendedKey) fingerprint() ([]byte, error) {
	pubKey, err := k.PublicKey()
	if err != nil {
		return nil, err
	}

	hash1 := sha256Hash(pubKey)
	hash2 := ripemd160Hash(hash1)

	return hash2[:4], nil
}

func (k *ExtendedKey) DerivePath(path []uint32) (*ExtendedKey, error) {
	key := k
	var err error

	for _, idx := range path {
		key, err = key.DeriveChild(idx)
		if err != nil {
			return nil, err
		}
	}

	return key, nil
}

func Harden(index uint32) uint32 {
	return index | HardenedKeyStart
}

func IsHardened(index uint32) bool {
	return index >= HardenedKeyStart
}

func sha256Hash(data []byte) []byte {
	hash := sha256.New()
	hash.Write(data)
	return hash.Sum(nil)
}

func ripemd160Hash(data []byte) []byte {
	h := ripemd160.New()
	h.Write(data)
	return h.Sum(nil)
}
