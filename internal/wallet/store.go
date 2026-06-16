package wallet

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/solocoder/crypto-wallet/internal/bip32"
	"github.com/solocoder/crypto-wallet/internal/bip39"
	"github.com/solocoder/crypto-wallet/internal/bip44"
)

type Wallet struct {
	ID            string
	Mnemonic      []string
	Seed          []byte
	MasterKey     *bip32.ExtendedKey
	CreatedAt     time.Time
	Verified      bool
	BTCAccounts   []bip44.AccountInfo
	ETHAccounts   []bip44.AccountInfo
	SessionToken  string
	LastActive    time.Time
}

type PrivateKeyEntry struct {
	Path       string
	PrivateKey []byte
	PublicKey  []byte
	Address    string
}

type Store struct {
	mu            sync.RWMutex
	wallets       map[string]*Wallet
	sessions      map[string]string
	privateKeys   map[string]map[string]*PrivateKeyEntry
}

var globalStore = &Store{
	wallets:     make(map[string]*Wallet),
	sessions:    make(map[string]string),
	privateKeys: make(map[string]map[string]*PrivateKeyEntry),
}

func GetStore() *Store {
	return globalStore
}

func (s *Store) CreateWallet(numAccounts uint32, addressesPerAccount uint32) (*Wallet, error) {
	mnemonic, err := bip39.GenerateMnemonic(bip39.EntropyBits128)
	if err != nil {
		return nil, fmt.Errorf("failed to generate mnemonic: %w", err)
	}

	return s.CreateWalletFromMnemonic(mnemonic, "", numAccounts, addressesPerAccount)
}

func (s *Store) CreateWalletFromMnemonic(mnemonic []string, passphrase string, numAccounts uint32, addressesPerAccount uint32) (*Wallet, error) {
	if err := bip39.ValidateMnemonic(mnemonic); err != nil {
		return nil, fmt.Errorf("invalid mnemonic: %w", err)
	}

	seed, err := bip39.MnemonicToSeed(mnemonic, passphrase)
	if err != nil {
		return nil, fmt.Errorf("failed to convert mnemonic to seed: %w", err)
	}

	masterKey, err := bip32.NewMasterKey(seed)
	if err != nil {
		return nil, fmt.Errorf("failed to create master key: %w", err)
	}

	walletID := generateWalletID()

	btcAccounts, err := bip44.GenerateBTCAccounts(masterKey, numAccounts, addressesPerAccount)
	if err != nil {
		return nil, fmt.Errorf("failed to generate BTC accounts: %w", err)
	}

	ethAccounts, err := bip44.GenerateETHAccounts(masterKey, numAccounts, addressesPerAccount)
	if err != nil {
		return nil, fmt.Errorf("failed to generate ETH accounts: %w", err)
	}

	wallet := &Wallet{
		ID:          walletID,
		Mnemonic:    mnemonic,
		Seed:        seed,
		MasterKey:   masterKey,
		CreatedAt:   time.Now(),
		Verified:    false,
		BTCAccounts: btcAccounts,
		ETHAccounts: ethAccounts,
		LastActive:  time.Now(),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.wallets[walletID] = wallet
	s.privateKeys[walletID] = make(map[string]*PrivateKeyEntry)

	s.cachePrivateKeys(wallet, numAccounts, addressesPerAccount)

	return wallet, nil
}

func (s *Store) cachePrivateKeys(wallet *Wallet, numAccounts uint32, addressesPerAccount uint32) {
	for accIdx := uint32(0); accIdx < numAccounts; accIdx++ {
		for addrIdx := uint32(0); addrIdx < addressesPerAccount; addrIdx++ {
			btcPath := bip44.NewBTCPath(accIdx, addrIdx)
			btcKey, err := bip44.DerivePath(wallet.MasterKey, btcPath)
			if err == nil {
				entry := &PrivateKeyEntry{
					Path:       btcPath.String(),
					PrivateKey: btcKey.Key,
					PublicKey:  mustGetPublicKey(btcKey),
					Address:    wallet.BTCAccounts[accIdx].Addresses[addrIdx].Address,
				}
				s.privateKeys[wallet.ID][btcPath.String()] = entry
			}

			ethPath := bip44.NewETHPath(accIdx, addrIdx)
			ethKey, err := bip44.DerivePath(wallet.MasterKey, ethPath)
			if err == nil {
				entry := &PrivateKeyEntry{
					Path:       ethPath.String(),
					PrivateKey: ethKey.Key,
					PublicKey:  mustGetPublicKey(ethKey),
					Address:    wallet.ETHAccounts[accIdx].Addresses[addrIdx].Address,
				}
				s.privateKeys[wallet.ID][ethPath.String()] = entry
			}
		}
	}
}

func mustGetPublicKey(key *bip32.ExtendedKey) []byte {
	pub, err := key.PublicKey()
	if err != nil {
		return nil
	}
	return pub
}

func (s *Store) GetWallet(walletID string) (*Wallet, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	wallet, exists := s.wallets[walletID]
	if exists {
		wallet.LastActive = time.Now()
	}
	return wallet, exists
}

func (s *Store) GetPrivateKey(walletID string, path string) (*PrivateKeyEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	keys, ok := s.privateKeys[walletID]
	if !ok {
		return nil, false
	}

	entry, exists := keys[path]
	return entry, exists
}

func (s *Store) MarkVerified(walletID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	wallet, exists := s.wallets[walletID]
	if !exists {
		return false
	}

	wallet.Verified = true
	return true
}

func (s *Store) GenerateChallenge(walletID string) (*bip39.VerificationChallenge, error) {
	wallet, exists := s.GetWallet(walletID)
	if !exists {
		return nil, fmt.Errorf("wallet not found")
	}

	return bip39.GenerateShuffledChallenge(wallet.Mnemonic)
}

func (s *Store) VerifyChallenge(walletID string, positions []int, response []string) bool {
	wallet, exists := s.GetWallet(walletID)
	if !exists {
		return false
	}

	verified := bip39.VerifyResponse(wallet.Mnemonic, positions, response)
	if verified {
		s.MarkVerified(walletID)
	}
	return verified
}

func (s *Store) CreateSession(walletID string) (string, error) {
	wallet, exists := s.GetWallet(walletID)
	if !exists {
		return "", fmt.Errorf("wallet not found")
	}

	if !wallet.Verified {
		return "", fmt.Errorf("wallet not verified")
	}

	token := generateSessionToken()

	s.mu.Lock()
	defer s.mu.Unlock()

	wallet.SessionToken = token
	wallet.LastActive = time.Now()
	s.sessions[token] = walletID

	return token, nil
}

func (s *Store) ValidateSession(token string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	walletID, exists := s.sessions[token]
	if !exists {
		return "", false
	}

	wallet, ok := s.wallets[walletID]
	if !ok {
		return "", false
	}

	if time.Since(wallet.LastActive) > 30*time.Minute {
		delete(s.sessions, token)
		return "", false
	}

	wallet.LastActive = time.Now()
	return walletID, true
}

func (s *Store) DeleteWallet(walletID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	wallet, exists := s.wallets[walletID]
	if exists {
		for i := range wallet.Seed {
			wallet.Seed[i] = 0
		}
		for i := range wallet.MasterKey.Key {
			wallet.MasterKey.Key[i] = 0
		}
		for i := range wallet.MasterKey.ChainCode {
			wallet.MasterKey.ChainCode[i] = 0
		}
	}

	if keys, ok := s.privateKeys[walletID]; ok {
		for _, entry := range keys {
			for i := range entry.PrivateKey {
				entry.PrivateKey[i] = 0
			}
		}
		delete(s.privateKeys, walletID)
	}

	if wallet != nil && wallet.SessionToken != "" {
		delete(s.sessions, wallet.SessionToken)
	}

	delete(s.wallets, walletID)
}

func (s *Store) GetAllWallets() []*Wallet {
	s.mu.RLock()
	defer s.mu.RUnlock()

	wallets := make([]*Wallet, 0, len(s.wallets))
	for _, w := range s.wallets {
		wallets = append(wallets, w)
	}
	return wallets
}

func (s *Store) GetAllAddresses(walletID string) ([]string, error) {
	wallet, exists := s.GetWallet(walletID)
	if !exists {
		return nil, fmt.Errorf("wallet not found")
	}

	addresses := make([]string, 0)

	for _, acc := range wallet.BTCAccounts {
		for _, addr := range acc.Addresses {
			addresses = append(addresses, addr.Address)
		}
	}

	for _, acc := range wallet.ETHAccounts {
		for _, addr := range acc.Addresses {
			addresses = append(addresses, addr.Address)
		}
	}

	return addresses, nil
}

func generateWalletID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func generateSessionToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "sess_" + hex.EncodeToString(b)
}
