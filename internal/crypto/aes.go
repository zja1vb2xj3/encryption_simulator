package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"golang.org/x/crypto/pbkdf2"
)

const (
	SaltSize  = 16
	KeySize   = 32
	IterCount = 100000
)

// 🔥 파일 식별용 매직값
var Magic = []byte("ENCFILE1")

// =========================
// KEY
// =========================

func DeriveKey(password, salt []byte) []byte {
	return pbkdf2.Key(password, salt, IterCount, KeySize, sha256.New)
}

// =========================
// ENCRYPT
// =========================

func EncryptData(plaintext, password []byte) ([]byte, error) {

	// SALT 생성
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}

	key := DeriveKey(password, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// nonce 생성
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	// 암호화 (tag 포함)
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	// 🔥 구조: MAGIC + SALT + NONCE + DATA
	result := make([]byte, 0)
	result = append(result, Magic...)
	result = append(result, salt...)
	result = append(result, nonce...)
	result = append(result, ciphertext...)

	return result, nil
}

// =========================
// DECRYPT
// =========================

func DecryptData(data, password []byte) ([]byte, error) {

	// 🔥 MAGIC 체크
	if len(data) < len(Magic) || string(data[:len(Magic)]) != string(Magic) {
		return nil, errors.New("암호화된 파일이 아님")
	}

	offset := len(Magic)

	if len(data) < offset+SaltSize {
		return nil, errors.New("잘못된 데이터 (salt 없음)")
	}

	salt := data[offset : offset+SaltSize]
	offset += SaltSize

	key := DeriveKey(password, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	if len(data) < offset+gcm.NonceSize() {
		return nil, errors.New("잘못된 데이터 (nonce 없음)")
	}

	nonce := data[offset : offset+gcm.NonceSize()]
	offset += gcm.NonceSize()

	ciphertext := data[offset:]

	// 🔥 인증 포함 복호화
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("복호화 실패 (비밀번호 틀림 또는 데이터 손상)")
	}

	return plaintext, nil
}