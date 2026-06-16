package bip39

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

const (
	EntropyBits128 = 128
	EntropyBits160 = 160
	EntropyBits192 = 192
	EntropyBits224 = 224
	EntropyBits256 = 256
)

type VerificationChallenge struct {
	Positions []int    `json:"positions"`
	Words     []string `json:"words"`
}

var wordMap map[string]int

func init() {
	wordMap = make(map[string]int, len(englishWordlist))
	for i, word := range englishWordlist {
		wordMap[word] = i
	}
}

func GenerateMnemonic(entropyBits int) ([]string, error) {
	if entropyBits%32 != 0 || entropyBits < EntropyBits128 || entropyBits > EntropyBits256 {
		return nil, fmt.Errorf("invalid entropy bits: %d (must be 128, 160, 192, 224, or 256)", entropyBits)
	}

	entropy := make([]byte, entropyBits/8)
	if _, err := rand.Read(entropy); err != nil {
		return nil, fmt.Errorf("failed to generate entropy: %w", err)
	}

	return entropyToMnemonic(entropy)
}

func entropyToMnemonic(entropy []byte) ([]string, error) {
	entropyBits := len(entropy) * 8
	checksumBits := entropyBits / 32
	totalBits := entropyBits + checksumBits

	checksum := sha256.Sum256(entropy)
	checksumBitsVal := checksum[0] >> (8 - checksumBits)

	entropyInt := new(big.Int).SetBytes(entropy)
	entropyInt.Lsh(entropyInt, uint(checksumBits))
	entropyInt.Or(entropyInt, big.NewInt(int64(checksumBitsVal)))

	words := make([]string, totalBits/11)
	mask := big.NewInt(0x7FF)

	for i := len(words) - 1; i >= 0; i-- {
		idx := new(big.Int).And(entropyInt, mask).Int64()
		words[i] = englishWordlist[idx]
		entropyInt.Rsh(entropyInt, 11)
	}

	return words, nil
}

func ValidateMnemonic(mnemonic []string) error {
	if len(mnemonic) == 0 {
		return fmt.Errorf("mnemonic cannot be empty")
	}

	for i, word := range mnemonic {
		if _, ok := wordMap[word]; !ok {
			return fmt.Errorf("invalid word at position %d: %q", i+1, word)
		}
	}

	entropyBits := len(mnemonic) * 11
	checksumBits := entropyBits / 33
	actualEntropyBits := entropyBits - checksumBits

	if actualEntropyBits%32 != 0 || actualEntropyBits < EntropyBits128 || actualEntropyBits > EntropyBits256 {
		return fmt.Errorf("invalid mnemonic length: %d words", len(mnemonic))
	}

	entropyInt := big.NewInt(0)
	for _, word := range mnemonic {
		idx := int64(wordMap[word])
		entropyInt.Lsh(entropyInt, 11)
		entropyInt.Or(entropyInt, big.NewInt(idx))
	}

	checksumMask := big.NewInt((1 << uint(checksumBits)) - 1)
	providedChecksum := new(big.Int).And(entropyInt, checksumMask).Int64()

	entropyInt.Rsh(entropyInt, uint(checksumBits))
	entropy := entropyInt.Bytes()

	expectedLen := actualEntropyBits / 8
	if len(entropy) < expectedLen {
		padded := make([]byte, expectedLen)
		copy(padded[expectedLen-len(entropy):], entropy)
		entropy = padded
	}

	checksum := sha256.Sum256(entropy)
	expectedChecksum := int64(checksum[0] >> (8 - checksumBits))

	if providedChecksum != expectedChecksum {
		return fmt.Errorf("invalid mnemonic checksum: word at position %d may be incorrect",
			findErrorPosition(mnemonic))
	}

	return nil
}

func findErrorPosition(mnemonic []string) int {
	for i := range mnemonic {
		for j := 0; j < len(englishWordlist); j++ {
			if mnemonic[i] == englishWordlist[j] {
				continue
			}
			testMnemonic := make([]string, len(mnemonic))
			copy(testMnemonic, mnemonic)
			testMnemonic[i] = englishWordlist[j]
			if validateChecksumOnly(testMnemonic) == nil {
				return i + 1
			}
		}
	}
	return 0
}

func validateChecksumOnly(mnemonic []string) error {
	entropyBits := len(mnemonic) * 11
	checksumBits := entropyBits / 33
	actualEntropyBits := entropyBits - checksumBits

	entropyInt := big.NewInt(0)
	for _, word := range mnemonic {
		idx, ok := wordMap[word]
		if !ok {
			return fmt.Errorf("invalid word")
		}
		entropyInt.Lsh(entropyInt, 11)
		entropyInt.Or(entropyInt, big.NewInt(int64(idx)))
	}

	checksumMask := big.NewInt((1 << uint(checksumBits)) - 1)
	providedChecksum := new(big.Int).And(entropyInt, checksumMask).Int64()

	entropyInt.Rsh(entropyInt, uint(checksumBits))
	entropy := entropyInt.Bytes()

	expectedLen := actualEntropyBits / 8
	if len(entropy) < expectedLen {
		padded := make([]byte, expectedLen)
		copy(padded[expectedLen-len(entropy):], entropy)
		entropy = padded
	}

	checksum := sha256.Sum256(entropy)
	expectedChecksum := int64(checksum[0] >> (8 - checksumBits))

	if providedChecksum != expectedChecksum {
		return fmt.Errorf("invalid checksum")
	}
	return nil
}

func MnemonicToSeed(mnemonic []string, passphrase string) ([]byte, error) {
	if err := ValidateMnemonic(mnemonic); err != nil {
		return nil, err
	}

	mnemonicStr := strings.Join(mnemonic, " ")
	salt := "mnemonic" + passphrase

	return pbkdf2.Key([]byte(mnemonicStr), []byte(salt), 2048, 64, sha512.New), nil
}

func GenerateVerificationChallenge(mnemonic []string) (*VerificationChallenge, error) {
	if err := ValidateMnemonic(mnemonic); err != nil {
		return nil, err
	}

	numPositions := 3 + int(randByte()%3)
	if numPositions > 5 {
		numPositions = 5
	}

	positions := make([]int, 0, numPositions)
	used := make(map[int]bool)

	for len(positions) < numPositions {
		pos := int(randByte()) % len(mnemonic)
		if !used[pos] {
			used[pos] = true
			positions = append(positions, pos)
		}
	}

	words := make([]string, len(positions))
	for i, pos := range positions {
		words[i] = mnemonic[pos]
	}

	return &VerificationChallenge{
		Positions: positions,
		Words:     words,
	}, nil
}

func GenerateShuffledChallenge(mnemonic []string) (*VerificationChallenge, error) {
	challenge, err := GenerateVerificationChallenge(mnemonic)
	if err != nil {
		return nil, err
	}

	shuffled := make([]string, len(challenge.Words))
	copy(shuffled, challenge.Words)

	for i := len(shuffled) - 1; i > 0; i-- {
		j := int(randByte()) % (i + 1)
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	}

	challenge.Words = shuffled
	return challenge, nil
}

func VerifyResponse(mnemonic []string, positions []int, response []string) bool {
	if len(positions) != len(response) {
		return false
	}

	for i, pos := range positions {
		if pos < 0 || pos >= len(mnemonic) {
			return false
		}
		if mnemonic[pos] != response[i] {
			return false
		}
	}

	return true
}

func randByte() byte {
	b := make([]byte, 1)
	_, err := rand.Read(b)
	if err != nil {
		panic(err)
	}
	return b[0]
}

func WordIndex(word string) (int, bool) {
	idx, ok := wordMap[word]
	return idx, ok
}

func GetWord(index int) (string, bool) {
	if index < 0 || index >= len(englishWordlist) {
		return "", false
	}
	return englishWordlist[index], true
}

func GetAllWords() []string {
	return englishWordlist
}

func SeedToMasterKey(seed []byte) ([]byte, []byte) {
	mac := sha512.New()
	mac.Write([]byte("Bitcoin seed"))
	mac.Write(seed)
	sum := mac.Sum(nil)

	left := sum[:32]
	right := sum[32:]

	return left, right
}

func DeriveChildKey(key []byte, chainCode []byte, index uint32) ([]byte, []byte, error) {
	if len(key) != 32 || len(chainCode) != 32 {
		return nil, nil, fmt.Errorf("invalid key or chain code length")
	}

	var data []byte
	if index >= 0x80000000 {
		data = append([]byte{0x00}, key...)
		indexBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(indexBytes, index)
		data = append(data, indexBytes...)
	} else {
		pubKey, err := derivePublicKey(key)
		if err != nil {
			return nil, nil, err
		}
		data = pubKey
		indexBytes := make([]byte, 4)
		binary.BigEndian.PutUint32(indexBytes, index)
		data = append(data, indexBytes...)
	}

	mac := sha512.New()
	mac.Write(chainCode)
	mac.Write(data)
	sum := mac.Sum(nil)

	newLeft := sum[:32]
	newRight := sum[32:]

	keyInt := new(big.Int).SetBytes(key)
	newLeftInt := new(big.Int).SetBytes(newLeft)

	secp256k1Order, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	newLeftInt.Add(newLeftInt, keyInt)
	newLeftInt.Mod(newLeftInt, secp256k1Order)

	newKey := newLeftInt.Bytes()
	if len(newKey) < 32 {
		padded := make([]byte, 32)
		copy(padded[32-len(newKey):], newKey)
		newKey = padded
	}

	return newKey, newRight, nil
}

func derivePublicKey(privKey []byte) ([]byte, error) {
	privKeyInt := new(big.Int).SetBytes(privKey)
	if privKeyInt.Sign() == 0 {
		return nil, fmt.Errorf("private key is zero")
	}

	secp256k1P, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	secp256k1A := big.NewInt(0)
	Gx, _ := new(big.Int).SetString("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
	Gy, _ := new(big.Int).SetString("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)

	resultX, resultY := scalarMult(Gx, Gy, privKeyInt, secp256k1A, secp256k1P)

	prefix := byte(0x03)
	if resultY.Bit(0) == 0 {
		prefix = byte(0x02)
	}

	pubKey := make([]byte, 33)
	pubKey[0] = prefix
	xBytes := resultX.Bytes()
	copy(pubKey[33-len(xBytes):], xBytes)

	return pubKey, nil
}

func scalarMult(x, y, k, a, p *big.Int) (*big.Int, *big.Int) {
	resultX := new(big.Int)
	resultY := new(big.Int)
	tempX := new(big.Int).Set(x)
	tempY := new(big.Int).Set(y)

	first := true
	for i := k.BitLen() - 1; i >= 0; i-- {
		if !first {
			resultX, resultY = pointDouble(resultX, resultY, a, p)
		}

		if k.Bit(i) == 1 {
			if first {
				resultX.Set(tempX)
				resultY.Set(tempY)
				first = false
			} else {
				resultX, resultY = pointAdd(resultX, resultY, tempX, tempY, a, p)
			}
		}
	}

	return resultX, resultY
}

func pointDouble(x, y, a, p *big.Int) (*big.Int, *big.Int) {
	if y.Sign() == 0 {
		return big.NewInt(0), big.NewInt(0)
	}

	lambda := new(big.Int).Mul(big.NewInt(3), new(big.Int).Mul(x, x))
	lambda.Add(lambda, a)

	y2 := new(big.Int).Mul(big.NewInt(2), y)
	y2Inv := new(big.Int).ModInverse(y2, p)
	lambda.Mul(lambda, y2Inv)
	lambda.Mod(lambda, p)

	x3 := new(big.Int).Mul(lambda, lambda)
	x3.Sub(x3, new(big.Int).Mul(big.NewInt(2), x))
	x3.Mod(x3, p)

	y3 := new(big.Int).Sub(x, x3)
	y3.Mul(y3, lambda)
	y3.Sub(y3, y)
	y3.Mod(y3, p)

	return x3, y3
}

func pointAdd(x1, y1, x2, y2, a, p *big.Int) (*big.Int, *big.Int) {
	if x1.Cmp(x2) == 0 && y1.Cmp(y2) == 0 {
		return pointDouble(x1, y1, a, p)
	}

	if x1.Cmp(x2) == 0 {
		return big.NewInt(0), big.NewInt(0)
	}

	lambda := new(big.Int).Sub(y2, y1)
	xSub := new(big.Int).Sub(x2, x1)
	xSubInv := new(big.Int).ModInverse(xSub, p)
	lambda.Mul(lambda, xSubInv)
	lambda.Mod(lambda, p)

	x3 := new(big.Int).Mul(lambda, lambda)
	x3.Sub(x3, x1)
	x3.Sub(x3, x2)
	x3.Mod(x3, p)

	y3 := new(big.Int).Sub(x1, x3)
	y3.Mul(y3, lambda)
	y3.Sub(y3, y1)
	y3.Mod(y3, p)

	return x3, y3
}
