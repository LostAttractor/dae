// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"uuid"
)

const (
	maxRandomValuesBytes = 65536
	maxGCMNonceBytes     = 1024
)

func cryptoError(name, message string) error {
	return fmt.Errorf("%s: %s", name, message)
}

func decodeCryptoBase64(encoded string, limit int64) ([]byte, error) {
	if encoded == "" {
		return nil, nil
	}
	if int64(base64.StdEncoding.DecodedLen(len(encoded))) > limit+2 {
		return nil, cryptoError("OperationError", "crypto input exceeds memory limit")
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, cryptoError("DataError", "invalid base64 input")
	}
	if int64(len(data)) > limit {
		return nil, cryptoError("OperationError", "crypto input exceeds memory limit")
	}
	return data, nil
}

func cryptoHashFactory(name string) (func() hash.Hash, error) {
	switch name {
	case "SHA-1":
		return sha1.New, nil
	case "SHA-256":
		return sha256.New, nil
	case "SHA-384":
		return sha512.New384, nil
	case "SHA-512":
		return sha512.New, nil
	default:
		return nil, cryptoError("NotSupportedError", fmt.Sprintf("unsupported digest algorithm %q", name))
	}
}

// runtimeCryptoBytes executes Web Crypto operations directly on raw byte slices
// (returning []byte, bool, or string) with zero base64 round-trips on data.
func runtimeCryptoBytes(ctx context.Context, op, spec, keyEncoded string, data []byte, limit int64) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, cryptoError("OperationError", "crypto input exceeds memory limit")
	}
	switch op {
	case "random":
		n, err := strconv.Atoi(spec)
		if err != nil || n < 0 {
			return nil, cryptoError("TypeError", "invalid random byte length")
		}
		if n > maxRandomValuesBytes {
			return nil, cryptoError("QuotaExceededError", "getRandomValues byte length exceeds 65536")
		}
		buf := make([]byte, n)
		if _, err := rand.Read(buf); err != nil {
			return nil, cryptoError("OperationError", "random generation failed")
		}
		return buf, nil

	case "uuid":
		return uuid.New().String(), nil

	case "digest":
		switch spec {
		case "SHA-1":
			sum := sha1.Sum(data)
			return sum[:], nil
		case "SHA-256":
			sum := sha256.Sum256(data)
			return sum[:], nil
		case "SHA-384":
			sum := sha512.Sum384(data)
			return sum[:], nil
		case "SHA-512":
			sum := sha512.Sum512(data)
			return sum[:], nil
		default:
			return nil, cryptoError("NotSupportedError", fmt.Sprintf("unsupported digest algorithm %q", spec))
		}

	case "hmac-sign":
		newHash, err := cryptoHashFactory(spec)
		if err != nil {
			return nil, err
		}
		key, err := decodeCryptoBase64(keyEncoded, limit)
		if err != nil {
			return nil, err
		}
		if len(key) == 0 {
			return nil, cryptoError("DataError", "HMAC key must not be empty")
		}
		mac := hmac.New(newHash, key)
		_, _ = mac.Write(data)
		var stack [64]byte
		sum := mac.Sum(stack[:0])
		out := make([]byte, len(sum))
		copy(out, sum)
		return out, nil

	case "hmac-verify":
		hashName, sigEncoded, err := parseHMACVerifySpec(spec)
		if err != nil {
			return nil, err
		}
		newHash, err := cryptoHashFactory(hashName)
		if err != nil {
			return nil, err
		}
		key, err := decodeCryptoBase64(keyEncoded, limit)
		if err != nil {
			return nil, err
		}
		if len(key) == 0 {
			return nil, cryptoError("DataError", "HMAC key must not be empty")
		}
		sig, err := decodeCryptoBase64(sigEncoded, limit)
		if err != nil {
			return nil, err
		}
		mac := hmac.New(newHash, key)
		_, _ = mac.Write(data)
		var stack [64]byte
		return hmac.Equal(mac.Sum(stack[:0]), sig), nil

	case "aes-gcm-encrypt", "aes-gcm-decrypt":
		return runtimeAESGCMBytes(op == "aes-gcm-encrypt", spec, keyEncoded, data, limit)

	case "aes-cbc-encrypt", "aes-cbc-decrypt":
		return runtimeAESCBCBytes(op == "aes-cbc-encrypt", spec, keyEncoded, data, limit)

	default:
		return nil, cryptoError("NotSupportedError", fmt.Sprintf("unsupported crypto operation %q", op))
	}
}

// runtimeCrypto is the string/base64 entry point preserved for direct callers.
func runtimeCrypto(ctx context.Context, op, spec, keyEncoded, dataEncoded string, limit int64) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch op {
	case "random":
		n, err := strconv.Atoi(spec)
		if err != nil || n < 0 {
			return nil, cryptoError("TypeError", "invalid random byte length")
		}
		if n > maxRandomValuesBytes {
			return nil, cryptoError("QuotaExceededError", "getRandomValues byte length exceeds 65536")
		}
		var stack [256]byte
		var buf []byte
		if n <= len(stack) {
			buf = stack[:n]
		} else {
			buf = make([]byte, n)
		}
		if _, err := rand.Read(buf); err != nil {
			return nil, cryptoError("OperationError", "random generation failed")
		}
		return base64.StdEncoding.EncodeToString(buf), nil

	case "uuid":
		return uuid.New().String(), nil

	case "digest":
		data, err := decodeCryptoBase64(keyEncoded, limit)
		if err != nil {
			return nil, err
		}
		res, err := runtimeCryptoBytes(ctx, op, spec, "", data, limit)
		if err != nil {
			return nil, err
		}
		return base64.StdEncoding.EncodeToString(res.([]byte)), nil

	default:
		data, err := decodeCryptoBase64(dataEncoded, limit)
		if err != nil {
			return nil, err
		}
		res, err := runtimeCryptoBytes(ctx, op, spec, keyEncoded, data, limit)
		if err != nil {
			return nil, err
		}
		if b, ok := res.([]byte); ok {
			return base64.StdEncoding.EncodeToString(b), nil
		}
		return res, nil
	}
}

func parseHMACVerifySpec(spec string) (hashName, sigEncoded string, err error) {
	if strings.HasPrefix(spec, "{") {
		var params struct {
			Hash      string `json:"hash"`
			Signature string `json:"signature"`
		}
		if err := jsonv2.Unmarshal(unsafeBytes(spec), &params); err != nil {
			return "", "", cryptoError("DataError", "invalid HMAC parameters")
		}
		return params.Hash, params.Signature, nil
	}
	hashName, sigEncoded, ok := strings.Cut(spec, ":")
	if !ok {
		return "", "", cryptoError("DataError", "invalid HMAC parameters")
	}
	return hashName, sigEncoded, nil
}

func parseAESGCMSpec(spec string) (ivEncoded, aadEncoded string, tagLength int, err error) {
	tagLength = 128
	if strings.HasPrefix(spec, "{") {
		var params struct {
			IV        string `json:"iv"`
			AAD       string `json:"aad"`
			TagLength *int   `json:"tagLength"`
		}
		if err := jsonv2.Unmarshal(unsafeBytes(spec), &params); err != nil {
			return "", "", 0, cryptoError("DataError", "invalid AES-GCM parameters")
		}
		if params.TagLength != nil {
			tagLength = *params.TagLength
		}
		return params.IV, params.AAD, tagLength, nil
	}
	var rest, tagStr string
	var ok bool
	ivEncoded, rest, ok = strings.Cut(spec, ":")
	if !ok {
		return "", "", 0, cryptoError("DataError", "invalid AES-GCM parameters")
	}
	tagStr, aadEncoded, ok = strings.Cut(rest, ":")
	if !ok {
		return "", "", 0, cryptoError("DataError", "invalid AES-GCM parameters")
	}
	if tagStr != "" {
		tagLength, err = strconv.Atoi(tagStr)
		if err != nil {
			return "", "", 0, cryptoError("DataError", "invalid AES-GCM parameters")
		}
	}
	return ivEncoded, aadEncoded, tagLength, nil
}

func runtimeAESGCMBytes(encrypt bool, spec, keyEncoded string, data []byte, limit int64) ([]byte, error) {
	ivEncoded, aadEncoded, tagLength, err := parseAESGCMSpec(spec)
	if err != nil {
		return nil, err
	}
	key, err := decodeCryptoBase64(keyEncoded, 64)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, cryptoError("DataError", "AES key must be 128, 192, or 256 bits")
	}
	iv, err := decodeCryptoBase64(ivEncoded, maxGCMNonceBytes)
	if err != nil {
		return nil, err
	}
	if len(iv) == 0 {
		return nil, cryptoError("OperationError", "AES-GCM iv must not be empty")
	}
	switch tagLength {
	case 96, 104, 112, 120, 128:
	case 32, 64:
		return nil, cryptoError("NotSupportedError", fmt.Sprintf("AES-GCM tagLength %d is not supported", tagLength))
	default:
		return nil, cryptoError("OperationError", fmt.Sprintf("invalid AES-GCM tagLength %d", tagLength))
	}
	tagBytes := tagLength / 8
	var aead cipher.AEAD
	switch {
	case len(iv) == 12 && tagBytes == 16:
		aead, err = cipher.NewGCM(block)
	case len(iv) == 12:
		aead, err = cipher.NewGCMWithTagSize(block, tagBytes)
	case tagBytes == 16:
		aead, err = cipher.NewGCMWithNonceSize(block, len(iv))
	default:
		return nil, cryptoError("NotSupportedError", "AES-GCM custom tagLength requires a 96-bit iv")
	}
	if err != nil {
		return nil, cryptoError("OperationError", err.Error())
	}
	aad, err := decodeCryptoBase64(aadEncoded, limit)
	if err != nil {
		return nil, err
	}
	if encrypt {
		if int64(len(data)+aead.Overhead()) > limit {
			return nil, cryptoError("OperationError", "AES-GCM output exceeds memory limit")
		}
		return aead.Seal(nil, iv, data, aad), nil
	}
	if len(data) < aead.Overhead() {
		return nil, cryptoError("OperationError", "AES-GCM ciphertext is too short")
	}
	// Decrypt in-place into the owned input buffer.
	out, err := aead.Open(data[:0], iv, data, aad)
	if err != nil {
		return nil, cryptoError("OperationError", "AES-GCM decryption failed")
	}
	return out, nil
}

func runtimeAESCBCBytes(encrypt bool, ivEncoded, keyEncoded string, data []byte, limit int64) ([]byte, error) {
	key, err := decodeCryptoBase64(keyEncoded, 64)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, cryptoError("DataError", "AES key must be 128, 192, or 256 bits")
	}
	iv, err := decodeCryptoBase64(ivEncoded, aes.BlockSize)
	if err != nil || len(iv) != aes.BlockSize {
		return nil, cryptoError("OperationError", "AES-CBC iv must be 16 bytes")
	}
	if encrypt {
		pad := aes.BlockSize - (len(data) % aes.BlockSize)
		if int64(len(data)+pad) > limit {
			return nil, cryptoError("OperationError", "AES-CBC output exceeds memory limit")
		}
		buf := make([]byte, len(data)+pad)
		copy(buf, data)
		for i := len(data); i < len(buf); i++ {
			buf[i] = byte(pad)
		}
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(buf, buf)
		return buf, nil
	}
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, cryptoError("OperationError", "AES-CBC ciphertext must be a non-empty multiple of 16 bytes")
	}
	// Decrypt in-place into the owned input buffer.
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(data, data)
	plain, ok := unpadPKCS7(data, aes.BlockSize)
	if !ok {
		return nil, cryptoError("OperationError", "AES-CBC decryption failed")
	}
	return plain, nil
}

func unpadPKCS7(data []byte, blockSize int) ([]byte, bool) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, false
	}
	pad := int(data[len(data)-1])
	valid := subtle.ConstantTimeLessOrEq(1, pad) & subtle.ConstantTimeLessOrEq(pad, blockSize)
	tail := data[len(data)-blockSize:]
	for i := range blockSize {
		inPad := subtle.ConstantTimeLessOrEq(blockSize-pad, i)
		eq := subtle.ConstantTimeByteEq(tail[i], byte(pad))
		valid &= subtle.ConstantTimeSelect(inPad, eq, 1)
	}
	if valid != 1 {
		return nil, false
	}
	return data[:len(data)-pad], true
}
