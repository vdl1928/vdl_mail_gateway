package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// HashPassword generates a SHA-256 hex digest of a password
func HashPassword(password string) string {
	h := sha256.Sum256([]byte(password))
	return hex.EncodeToString(h[:])
}

// deriveKey derives a 32-byte AES key from a passphrase using SHA-256
func deriveKey(passphrase string) []byte {
	k := sha256.Sum256([]byte(passphrase))
	return k[:]
}

// EncryptAESGCM encrypts plaintext using an AES-256-GCM cipher keyed by the secretKey passphrase
func EncryptAESGCM(plaintext string, secretKey string) (string, error) {
	key := deriveKey(secretKey)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return hex.EncodeToString(ciphertext), nil
}

// DecryptAESGCM decrypts a hex-encoded AES-256-GCM ciphertext using the secretKey passphrase
func DecryptAESGCM(ciphertextHex string, secretKey string) (string, error) {
	data, err := hex.DecodeString(ciphertextHex)
	if err != nil {
		return "", fmt.Errorf("invalid ciphertext hex: %w", err)
	}

	key := deriveKey(secretKey)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", errors.New("ciphertext too short")
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("decryption failed (invalid key or corrupted data): %w", err)
	}

	return string(plaintext), nil
}

// -----------------------------------------------------------------------------
// In-Memory Password Cache with 2-Minute TTL (Thread-Safe)
// -----------------------------------------------------------------------------

type cachedPassword struct {
	password  string
	expiresAt time.Time
}

type PasswordCache struct {
	mu    sync.RWMutex
	items map[string]cachedPassword
}

var globalCache = &PasswordCache{
	items: make(map[string]cachedPassword),
}

// GetCache returns the singleton cache instance
func GetCache() *PasswordCache {
	return globalCache
}

// Get retrieves decrypted master password from cache if still valid
func (c *PasswordCache) Get(credID int64, secretType string) (string, bool) {
	key := fmt.Sprintf("%d:%s", credID, secretType)
	c.mu.RLock()
	defer c.mu.RUnlock()

	item, exists := c.items[key]
	if !exists {
		return "", false
	}
	if time.Now().After(item.expiresAt) {
		return "", false
	}
	return item.password, true
}

// Set stores decrypted master password in cache with a 2-minute TTL
func (c *PasswordCache) Set(credID int64, secretType string, password string, ttl time.Duration) {
	key := fmt.Sprintf("%d:%s", credID, secretType)
	c.mu.Lock()
	defer c.mu.Unlock()

	c.items[key] = cachedPassword{
		password:  password,
		expiresAt: time.Now().Add(ttl),
	}
}

// Invalidate removes cached entries for a given credential ID
func (c *PasswordCache) Invalidate(credID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.items, fmt.Sprintf("%d:app", credID))
	delete(c.items, fmt.Sprintf("%d:api", credID))
}
