package main

import (
	"fmt"
	"os"
	"path/filepath"

	"encryption-simulator/internal/crypto"
	"encryption-simulator/internal/file"
)

func isEncrypted(data []byte) bool {
	return len(data) >= len(crypto.Magic) &&
		string(data[:len(crypto.Magic)]) == string(crypto.Magic)
}

func main() {

	root := "testdata"
	password := []byte("1234")

	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {

		if err != nil {
			return nil
		}

		if info.IsDir() {
			return nil
		}

		data, err := file.ReadFile(path)
		if err != nil {
			fmt.Println("읽기 실패:", path)
			return nil
		}

		// 암호화된 파일만 처리
		if !isEncrypted(data) {
			return nil
		}

		result, err := crypto.DecryptData(data, password)
		if err != nil {
			fmt.Println("복호화 실패:", path)
			return nil
		}

		err = file.WriteFile(path, result)
		if err != nil {
			fmt.Println("쓰기 실패:", path)
			return nil
		}

		fmt.Println("복호화 완료:", path)

		return nil
	})

	fmt.Println("전체 복호화 완료")
}